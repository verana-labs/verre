import type {
  W3cVerifiableCredential,
  W3cPresentation,
  W3cJsonLdVerifiableCredential,
  W3cJsonLdVerifiablePresentation,
  W3cCredentialSubject,
} from '@credo-ts/core'

import { DIDDocument, DIDResolutionResult, Resolver, Service } from 'did-resolver'

import { resolverInstance } from '../libraries/index.js'
import {
  ECS,
  EcsEcosystem,
  IRegistryAdapter,
  ResolverConfig,
  TrustResolution,
  TrustErrorCode,
  ResolvedCredential,
  PresentationSummary,
  ParticipantRef,
  InternalResolverConfig,
  VerifiablePublicRegistry,
  TrustResolutionOutcome,
  Participant,
  ParticipantListResponse,
  ParticipantState,
  CredentialResolution,
  VerifyParticipantOptions,
  ParticipantRole,
  LogLevel,
  IVerreLogger,
  FailedCredential,
  CREDENTIAL_FORMAT_LDP_VC,
  CredentialSchemaRef,
} from '../types.js'
import {
  buildMetadata,
  fetchFailureCode,
  fetchJson,
  fetchSchemaCredential,
  fetchSchemaText,
  handleTrustError,
  identifySchema,
  computeCredentialDigestJCS,
  TrustError,
  validateSchemaContent,
  verifyDigestSRI,
  verifySignature,
  VerreLogger,
} from '../utils/index.js'

type CredentialResult = {
  credential: ResolvedCredential
  outcome: TrustResolutionOutcome
}

/** How to verify the proof of the JSON Schema Credentials met while processing ([TR-3]). */
type SchemaCredentialProofOptions = { didResolver: Resolver }

/**
 * The credential a schema credential is validated for. `processCredential` builds it when it
 * recurses from a credential into its `JsonSchemaCredential` schema.
 */
type PresentedCredential = {
  issuer: string
  /** The issuance instant: `validFrom` (VC Data Model 2.0) or `issuanceDate` (1.1). */
  issuanceDate?: string
  /** The credential subject, validated against the subject schema. */
  attrs: Record<string, string>
  /** The credential the validation started from: sources the validity window and the raw credential exposed. */
  credential: W3cVerifiableCredential
}

/** What `processCredential` needs besides the credential and the registries. */
type ProcessCredentialOptions = {
  logger: IVerreLogger
  skipDigestSRICheck?: boolean
  /** Ecosystems allowed to define Essential Credential Schemas; undefined accepts any. */
  ecsEcosystems?: EcsEcosystem[]
  /** Verify the proof of the schema credentials met ([TR-3]); undefined skips the check. */
  schemaCredentialProof?: SchemaCredentialProofOptions
  /** Set by the recursion only: the credential being validated against this schema credential. */
  presented?: PresentedCredential
}

/** Maps an indexed Participant to the trimmed reference verre exposes as evidence. */
function toParticipantRef(
  participant: Pick<
    Participant,
    'id' | 'role' | 'created' | 'effective_from' | 'effective_until' | 'participant_state'
  >,
): ParticipantRef {
  return {
    id: participant.id,
    role: participant.role,
    ...(participant.effective_from ? { effectiveFrom: participant.effective_from } : {}),
    ...(participant.effective_until ? { effectiveUntil: participant.effective_until } : {}),
    ...(participant.participant_state ? { state: participant.participant_state } : {}),
  }
}

export function earliestBoundary(values: Array<string | null | undefined>): string | null {
  const times = values
    .filter((value): value is string => typeof value === 'string' && value.length > 0)
    .map(value => Date.parse(value))
    .filter(time => Number.isFinite(time))
  return times.length > 0 ? new Date(Math.min(...times)).toISOString() : null
}

/**
 * Resolves a Decentralized Identifier (DID) and performs trust validation.
 *
 * This is the main entrypoint for resolving a DID. It retrieves the DID Document,
 * validates its structure, and checks the trust status of the identifier and its services
 * using the provided verifiable public registry.
 *
 * @param did - The Decentralized Identifier to resolve (e.g., `did:key:...`, `did:web:...`, etc.).
 * @param options - Configuration options for the resolver.
 * @param options.verifiablePublicRegistries - *(Optional)* The registry public registries URIs used to validate the DID and its services.
 * @param options.didResolver - *(Optional)* A custom DID resolver instance to override the default resolver behavior.
 * @param options.cache (optional): Cache for trust resolution results. When provided, a successful resolution is stored keyed by DID and returned directly on subsequent calls. Any object implementing the `TrustResolutionCache` interface is accepted, the library provides `InMemoryCache` as a built-in implementation.
 * @param options.skipDigestSRICheck - *(Optional)* When true, skips verification of the credential integrity (digestSRI). Defaults to false.
 * @param options.logger - *(Optional)* Logger instance for the resolution process. Accepts any object that implements the `IVerreLogger` interface.
 * This flag applies **only to credential verification** and its value is determined by the calling service, which is responsible
 * for managing cache validity (e.g. TTL, revocation checks).
 *
 * @returns A promise that resolves to a `TrustResolution` object containing the resolution result,
 * DID document metadata, and trust validation outcome.
 */
// Linked-VP service fragments a trust resolver considers. [VT-CRED-W3C-LINKED-VP] mandates
// #vpr-schemas-*-vtc-vp; the -c-vp forms are kept for backward compatibility with older agents.
export const LINKED_VP_FRAGMENT_PATTERNS = [
  /^vpr-schemas-.*-vtc-vp$/,
  /^vpr-schemas.*-c-vp$/,
  /^vpr-ecs.*-c-vp$/,
]

export async function resolveDID(did: string, options: ResolverConfig): Promise<TrustResolution> {
  const internalOptions: InternalResolverConfig = {
    ...options,
    didResolver: options.didResolver ?? resolverInstance,
  }
  return await _resolve(did, internalOptions)
}

/**
 * Verifies whether a given issuer is an authorized Participant for a specific credential
 * according to the trust registries and schema definitions.
 *
 * @param options - Configuration object containing all required data.
 * @param options.did - The DID of the entity to validate.
 * @param options.jsonSchemaCredentialId - URL or identifier for the JSON schema of the credential.
 * @param options.issuanceDate - The date at which the credential was issued.
 * @param options.verifiablePublicRegistries - A list of public trust registries used for validation.
 * @param options.role - The Participant role to verify.
 * @param options.didResolver - (Optional) DID resolver used to verify the proof of the JSON Schema Credential ([TR-3]).
 * @param options.skipSchemaCredentialProofCheck - (Optional) When true, that proof is not verified. Defaults to false.
 * @param options.logger - (Optional) Logger used for debugging.
 */
export async function verifyParticipant(options: VerifyParticipantOptions) {
  const logger = options.logger ?? new VerreLogger(LogLevel.NONE)
  try {
    const { did, jsonSchemaCredentialId, issuanceDate, verifiablePublicRegistries, role } = options
    logger.debug('Verifying participant', { role })
    const credential = await fetchSchemaCredential<W3cVerifiableCredential>(jsonSchemaCredentialId)
    const schemaCredentialProof = schemaCredentialProofOptions(options)
    if (schemaCredentialProof) {
      await verifySchemaCredentialProof(credential, jsonSchemaCredentialId, schemaCredentialProof, logger)
    }
    const { subject } = resolveSchemaAndSubject(credential, logger)
    const { api, schemaId, adapter } = resolveSchemaRef(getRefUrl(subject), verifiablePublicRegistries)
    if (!api || schemaId === undefined) {
      throw new TrustError(
        TrustErrorCode.NOT_SUPPORTED,
        `Cannot verify a Participant for a schema outside a verifiable public registry: ${jsonSchemaCredentialId}`,
      )
    }
    await verifyAuthorization(api, schemaId, issuanceDate, did, role, logger, adapter)
    logger.debug('Participant verified successfully')
    return { verified: true }
  } catch (error) {
    logger.error('Participant verification failed', error)
    return { verified: false }
  }
}

/**
 * Resolves and validates a W3C Verifiable Credential by extracting and verifying
 * the issuer's DID and evaluating the credential against the configured trust registries.
 *
 * @param cred   The W3C Verifiable Credential to be resolved and assessed.
 * @param options Configuration object containing the DID resolver and the set
 *                of verifiable public registries used during trust evaluation.
 *
 * @returns A TrustResolution object containing the issuer's DID Document,
 *          the verification outcome, and any associated service information.
 */
export async function resolveCredential(
  credential: W3cVerifiableCredential,
  options: ResolverConfig,
): Promise<CredentialResolution> {
  const logger = options.logger ?? new VerreLogger(LogLevel.NONE)
  try {
    const { verifiablePublicRegistries, skipDigestSRICheck, ecsEcosystems } = options
    const { credential: w3cCredential, outcome } = await processCredential(
      credential,
      verifiablePublicRegistries ?? [],
      {
        logger,
        skipDigestSRICheck,
        ecsEcosystems,
        schemaCredentialProof: schemaCredentialProofOptions(options),
      },
    )
    return { verified: true, outcome, issuer: w3cCredential.issuer }
  } catch (error) {
    const issuer = typeof credential.issuer === 'string' ? credential.issuer : (credential.issuer?.id ?? null)
    logger.error('Credential resolution failed', error)
    return { verified: false, outcome: TrustResolutionOutcome.INVALID, issuer }
  }
}

/**
 * Resolves Trust Registry metadata from a schema reference URL by identifying
 * the matching registry, deriving the normalized schema URL, and determining
 * the trust outcome.
 *
 * @param refUrl The schema reference URL to resolve.
 * @param verifiablePublicRegistries Optional list of registries used for matching and trust evaluation.
 * @returns The resolved trust registry base URL, schema ID, trust outcome, and normalized schema URL.
 */
function resolveSchemaRef(
  ref: string,
  verifiablePublicRegistries?: VerifiablePublicRegistry[],
): {
  api?: string
  schemaId?: number
  outcome: TrustResolutionOutcome
  schemaUrl: string
  adapter?: IRegistryAdapter
  vpr?: string
  version?: string
} {
  const parsed = /^(vpr:[^:]+:[^:]+):cs:(\d+)$/.exec(ref)
  if (parsed) {
    const registry = verifiablePublicRegistries?.find(r => r.scheme === parsed[1])
    if (!registry) {
      throw new TrustError(TrustErrorCode.NOT_SUPPORTED, `Unknown verifiable public registry for: ${ref}`)
    }
    const api = registry.api[0]?.replace(/\/$/, '') ?? ''
    const schemaId = Number(parsed[2])
    return {
      api,
      schemaId,
      outcome: registry.production ? TrustResolutionOutcome.VERIFIED : TrustResolutionOutcome.VERIFIED_TEST,
      schemaUrl: `${api}/v4/credential-schema/js/${schemaId}`,
      adapter: registry.adapter,
      vpr: registry.scheme,
      version: registry.version,
    }
  }

  // self-issued schemas belong to no VPR, so there is no registry to authorise against
  new URL(ref)
  return { outcome: TrustResolutionOutcome.NOT_TRUSTED, schemaUrl: ref }
}

/**
 * Internal resolution and trust processing logic.
 *
 * Only use this method directly if you need to customize advanced resolution behavior.
 * This function supports injecting internal attributes (`attrs`), which are used during
 * recursive calls when resolving a parent DID Document associated with the original DID.
 *
 * For most use cases, prefer using the public `resolve` function.
 *
 * @internal
 */
// a resolution made under an allowlist must not be served to a caller using a different one
function cacheKeyFor(did: string, ecsEcosystems?: EcsEcosystem[]): string {
  if (!ecsEcosystems) return did
  const allowlist = ecsEcosystems
    .map(e => `${e.vpr}|${e.did}`)
    .sort()
    .join(',')
  return `${did}#ecs:${allowlist}`
}

async function _resolve(did: string, options: InternalResolverConfig): Promise<TrustResolution> {
  const cacheKey = cacheKeyFor(did, options.ecsEcosystems)
  const cached = options.cache?.get(cacheKey)
  const cachedValue = cached ? await cached : undefined
  if (cachedValue?.verified === true) return cached as Promise<TrustResolution>

  try {
    const didDocument = await retrieveDidDocument(did, options.didResolver)

    try {
      const result = await processDidDocument(did, didDocument, options)
      options.cache?.set(cacheKey, Promise.resolve(result))
      return result
    } catch (error) {
      return handleTrustError(error, didDocument)
    }
  } catch (error) {
    return handleTrustError(error)
  }
}

/**
 * Processes a DID Document to extract credentials and determine the associated verifiable service.
 *
 * This method iterates through the services listed in a DID Document and:
 * - Resolves and verifies credentials embedded in Linked Verifiable Presentations.
 * - Queries Verifiable Public Registries for trusted data.
 * - Determines the appropriate verifiable service based on credentials.
 *
 * It attempts to associate a trusted service with the DID either by:
 * - Resolving a service credential issued by another DID, or
 * - Falling back to a service credential included directly in the document.
 *
 * It also identifies the credential of the issuer (organization or person) if present.
 *
 * @param {string} did - The DID being processed.
 * @param {DIDDocument} didDocument - The DID Document that may include verifiable services.
 * @param {Resolver} [didResolver] - Optional DID resolver instance for nested resolution.
 * @param {IService} [attrs] - Optional pre-identified verifiable service to use.
 * @param {VerifiablePublicRegistry[]} verifiablePublicRegistries - The registry public registries URIs used for validation and lookup.
 * @param {TrustResolutionCache} cache - Optional provides cache instance for trust resolution results.
 * @param {boolean} skipDigestSRICheck - Optional When true, skips verification of the credential integrity (digestSRI). Defaults to false.
 *
 * @returns {Promise<TrustResolution>} An object containing:
 * - The original DID Document
 * - Extracted issuer credential (organization or person)
 * - Identified verifiable service credential
 * - Metadata
 *
 * @throws {TrustError} If no supported service types are found, or if no valid credentials can be resolved.
 *
 * Notes:
 * - Only the first credential from a Verifiable Presentation is currently processed.
 * - The function supports two types of trusted resolution flows:
 *    1. Direct: When the issuer equals the DID.
 *    2. Indirect: When the service is issued by an external trusted DID and is resolvable.
 */
async function processDidDocument(
  did: string,
  didDocument: DIDDocument,
  options: InternalResolverConfig,
): Promise<TrustResolution> {
  const logger = options.logger ?? new VerreLogger(LogLevel.NONE)
  logger.debug('Processing DID document', { did, serviceCount: didDocument?.service?.length })

  if (!didDocument?.service) {
    throw new TrustError(TrustErrorCode.NOT_FOUND, 'Failed to retrieve DID Document with service.')
  }
  const { verifiablePublicRegistries, didResolver, attrs, skipDigestSRICheck, ecsEcosystems } = options
  const schemaCredentialProof = schemaCredentialProofOptions(options)

  const credentials: ResolvedCredential[] = []
  const presentations: PresentationSummary[] = []
  const failedCredentials: FailedCredential[] = []
  let serviceProvider: ResolvedCredential | undefined
  let service: ResolvedCredential | undefined = attrs
  let outcome: TrustResolutionOutcome = TrustResolutionOutcome.NOT_TRUSTED
  let anchorPattern: 'self' | 'parent' | undefined
  let delegatedExpiresAtTime: string | null | undefined

  logger.debug('Processing DID services', { serviceCount: didDocument.service.length })
  const serviceResults = await Promise.all(
    didDocument.service.map(async didService => {
      const { type, id } = didService
      const matchesPattern = LINKED_VP_FRAGMENT_PATTERNS.some(pattern => pattern.test(id.split('#')[1]))
      logger.debug('Evaluating DID service', { id, type, matchesPattern })
      if (type !== 'LinkedVerifiablePresentation' || !matchesPattern) return undefined

      try {
        logger.debug('Resolving linked VP service', { id })
        const vp = await resolveServiceVP(didService)
        if (!vp)
          throw new TrustError(
            TrustErrorCode.NOT_SUPPORTED,
            `Invalid Linked Verifiable Presentation for service id: '${id}'`,
          )

        logger.debug('Getting verified credential from VP', { id })
        const { credential, outcome: vpOutcome } = await getVerifiedCredential(
          vp,
          verifiablePublicRegistries ?? [],
          logger,
          didResolver,
          skipDigestSRICheck,
          ecsEcosystems,
          schemaCredentialProof,
        )
        credentials.push(credential)
        const carried = await resolveCarriedCredentials(
          vp,
          credential.id,
          verifiablePublicRegistries ?? [],
          logger,
          skipDigestSRICheck,
          ecsEcosystems,
          schemaCredentialProof,
        )
        presentations.push({
          serviceId: id,
          endpoint: firstEndpoint(didService),
          credentials: [credential, ...carried.credentials],
          unresolvableCredentialIds: carried.unresolvableCredentialIds,
          invalidCredentialIds: carried.invalidCredentialIds,
        })
        outcome = vpOutcome

        const isServiceCred = credential.ecs === ECS.SERVICE
        const isExternalIssuer = credential.issuer !== did

        if (isServiceCred) anchorPattern = isExternalIssuer ? 'parent' : 'self'

        if (isServiceCred && isExternalIssuer) {
          logger.debug('Processing external issuer service credential', { issuer: credential.issuer })
          const resolution = await _resolve(credential.issuer, { ...options, attrs: credential })
          service = resolution.service
          serviceProvider = resolution.serviceProvider
          delegatedExpiresAtTime = resolution.expiresAtTime
          if (!resolution.verified && resolution.metadata?.errorCode) {
            return {
              errorCode: resolution.metadata.errorCode,
              errorMessage: resolution.metadata.errorMessage ?? `Issuer ${credential.issuer} is not trusted`,
            }
          }
        }
        return undefined
      } catch (error) {
        logger.debug('Linked VP resolution failed', { id, error })
        const failure = classifyVpFailure(error)
        failedCredentials.push(...failure.failedCredentials)
        presentations.push({
          serviceId: id,
          endpoint: firstEndpoint(didService),
          credentials: [],
          unresolvableCredentialIds: failure.unresolvableCredentialIds,
          invalidCredentialIds: failure.invalidCredentialIds,
        })
        return { errorCode: failure.errorCode, errorMessage: failure.errorMessage }
      }
    }),
  )

  service ??= credentials.find(cred => cred.ecs === ECS.SERVICE)
  serviceProvider ??= credentials.find(cred => cred.ecs === ECS.ORG || cred.ecs === ECS.PERSONA)

  // trust is derived only from the ECS anchors; other credentials only ride along the sections.
  if (serviceProvider && service) {
    return {
      didDocument,
      outcome,
      verified: true,
      service,
      serviceProvider,
      ...(anchorPattern ? { anchorPattern } : {}),
      expiresAtTime: earliestBoundary([
        service.validUntil,
        serviceProvider.validUntil,
        ...service.subjectParticipants.map(participant => participant.effectiveUntil),
        ...serviceProvider.subjectParticipants.map(participant => participant.effectiveUntil),
        delegatedExpiresAtTime,
      ]),
      presentations,
      ...(failedCredentials.length > 0 ? { failedCredentials } : {}),
    }
  }

  // the ECS anchors did not both resolve: not trusted, but return everything gathered — never collapse.
  const firstFailure = serviceResults.find(result => result !== undefined)
  return {
    didDocument,
    verified: false,
    outcome: TrustResolutionOutcome.INVALID,
    metadata: firstFailure
      ? buildMetadata(firstFailure.errorCode, firstFailure.errorMessage)
      : buildMetadata(TrustErrorCode.NOT_FOUND, 'Valid serviceProvider and service were not found'),
    ...(anchorPattern ? { anchorPattern } : {}),
    ...(service ? { service } : {}),
    ...(serviceProvider ? { serviceProvider } : {}),
    presentations,
    ...(failedCredentials.length > 0 ? { failedCredentials } : {}),
  }
}

/** The first serviceEndpoint of a DID service, as a string (for evidence). */
function firstEndpoint(service: Service): string {
  const endpoint = Array.isArray(service.serviceEndpoint)
    ? service.serviceEndpoint[0]
    : service.serviceEndpoint
  return typeof endpoint === 'string' ? endpoint : ''
}

/**
 * Fetches and validates a DID Document.
 * @param did - The DID to fetch.
 * @returns A promise resolving to the resolution result.
 */
async function retrieveDidDocument(did: string, didResolver?: Resolver): Promise<DIDDocument> {
  let resolutionResult: DIDResolutionResult
  try {
    resolutionResult = await (didResolver?.resolve(did) ?? resolverInstance.resolve(did))
  } catch (error) {
    throw new TrustError(TrustErrorCode.UNAVAILABLE, `DID resolution failed for ${did}: ${error}`)
  }
  const didDocument = resolutionResult?.didDocument
  if (!didDocument) {
    const { error, message } = resolutionResult?.didResolutionMetadata ?? {}
    // a peer that does not answer is not a failed check, so the caller can retry it
    const code = error === 'internalError' ? TrustErrorCode.UNAVAILABLE : TrustErrorCode.NOT_FOUND
    throw new TrustError(code, `DID resolution failed for ${did}${message ? `: ${message}` : ''}`)
  }
  return didDocument
}

/**
 * Extracts a Linked Verifiable Presentation (VP) from a service endpoint.
 *
 * This function retrieves a Verifiable Presentation from the provided service's
 * endpoint(s). It filters out invalid endpoints, attempts to fetch the VP, and
 * returns the service enriched with the retrieved VP.
 *
 * @param service - The service containing the endpoint(s) pointing to a Verifiable Presentation.
 * @returns A promise resolving to the service with an attached Verifiable Presentation.
 * @throws An error if no valid endpoints are found or if the request fails.
 */
async function resolveServiceVP(service: Service): Promise<W3cPresentation> {
  const endpoints = Array.isArray(service.serviceEndpoint)
    ? service.serviceEndpoint
    : [service.serviceEndpoint]
  if (!endpoints.length) throw new TrustError(TrustErrorCode.NOT_FOUND, 'No valid endpoints found')

  for (const endpoint of endpoints) {
    try {
      return await fetchJson<W3cPresentation>(endpoint)
    } catch (error) {
      // a transient failure (429, 5xx, network) keeps its UNAVAILABLE code, so the caller can retry
      const code =
        (error instanceof TrustError ? error.metadata.errorCode : undefined) ?? TrustErrorCode.INVALID_REQUEST
      throw new TrustError(code, `Failed to fetch VP from ${endpoint}: ${error}`)
    }
  }
  throw new TrustError(TrustErrorCode.INVALID, 'No valid endpoints found')
}

/**
 * Extracts a valid verifiable credential from a Verifiable Presentation.
 * @param vp - The Verifiable Presentation to parse.
 * @param verifiablePublicRegistries - The registry public registries URLs used for validation and lookup.
 * @returns A valid Verifiable Credential.
 * @throws Error if no valid credential is found.
 */
async function getVerifiedCredential(
  vp: W3cPresentation,
  verifiablePublicRegistries: VerifiablePublicRegistry[],
  logger: IVerreLogger,
  didResolver: Resolver,
  skipDigestSRICheck?: boolean,
  ecsEcosystems?: EcsEcosystem[],
  schemaCredentialProof?: SchemaCredentialProofOptions,
): Promise<CredentialResult> {
  logger.debug('Verifying credential', { vp })

  const w3cCredential = getCredential(vp)
  const isVerified = await verifySignature(vp as W3cJsonLdVerifiablePresentation, didResolver, logger)
  if (!isVerified.result) {
    const message = 'The verifiable credential proof is not valid with: ' + isVerified.error
    throw new TrustError(
      TrustErrorCode.INVALID,
      message,
      isVerified.failedCredentials ?? [
        {
          id: typeof w3cCredential?.id === 'string' ? w3cCredential.id : undefined,
          format: CREDENTIAL_FORMAT_LDP_VC,
          error: isVerified.error ?? message,
          errorCode: TrustErrorCode.INVALID,
        },
      ],
    )
  }

  logger.debug('Credential verified successfully')
  try {
    return await processCredential(w3cCredential, verifiablePublicRegistries, {
      logger,
      skipDigestSRICheck,
      ecsEcosystems,
      schemaCredentialProof,
    })
  } catch (error) {
    throw toCredentialFailure(error, w3cCredential)
  }
}

/**
 * Finds a valid Verifiable Credential inside a Verifiable Presentation.
 * @param vp - The Verifiable Presentation to search.
 * @returns The first valid Verifiable Credential.
 * @throws Error if no valid credential is found.
 */
function getCredential(vp: W3cPresentation): W3cVerifiableCredential {
  if (
    !vp.verifiableCredential ||
    !Array.isArray(vp.verifiableCredential) ||
    vp.verifiableCredential.length === 0
  ) {
    throw new TrustError(TrustErrorCode.NOT_FOUND, 'No verifiable credential found in the response')
  }

  const validCredential = vp.verifiableCredential.find(vc => vc.type.includes('VerifiableCredential')) as
    | W3cVerifiableCredential
    | undefined

  if (!validCredential) {
    throw new TrustError(TrustErrorCode.INVALID, 'No valid verifiable credential found in the response')
  }

  return validCredential
}

function isUnresolvableCode(code: TrustErrorCode | undefined): boolean {
  return (
    code === TrustErrorCode.NOT_SUPPORTED ||
    code === TrustErrorCode.NOT_FOUND ||
    code === TrustErrorCode.NOT_AUTHORIZED ||
    code === TrustErrorCode.NO_ANCHORED_DIGEST ||
    code === TrustErrorCode.INVALID_REQUEST ||
    code === TrustErrorCode.UNAVAILABLE
  )
}

/**
 * Splits a VP-processing failure into the per-presentation buckets the spec groups by
 * the `failedCredentials` it carried, plus each id classified as unresolvable
 * (no trust chain) or invalid (structurally). A VP-level failure with no per-credential detail
 * (e.g. an unfetchable endpoint) yields a single entry with no id to classify.
 */
function classifyVpFailure(error: unknown): Pick<
  PresentationSummary,
  'unresolvableCredentialIds' | 'invalidCredentialIds'
> & {
  errorCode: TrustErrorCode
  errorMessage: string
  failedCredentials: FailedCredential[]
} {
  const errorCode =
    error instanceof TrustError
      ? (error.metadata.errorCode ?? TrustErrorCode.INVALID)
      : TrustErrorCode.INVALID
  const errorMessage = error instanceof Error ? error.message : String(error)
  const failedCredentials =
    error instanceof TrustError && error.failedCredentials
      ? error.failedCredentials
      : [{ format: CREDENTIAL_FORMAT_LDP_VC, error: errorMessage, errorCode }]

  const unresolvableCredentialIds: string[] = []
  const invalidCredentialIds: string[] = []
  for (const failure of failedCredentials) {
    if (failure.id === undefined) continue
    ;(isUnresolvableCode(failure.errorCode) ? unresolvableCredentialIds : invalidCredentialIds).push(
      failure.id,
    )
  }
  return { errorCode, errorMessage, failedCredentials, unresolvableCredentialIds, invalidCredentialIds }
}

/**
 * Resolves the credentials a VP carries beyond the one driving the verdict. keeps
 * these out of `trusted`/`expiresAtTime`, so a failure here only classifies the credential —
 * unresolvable (no trust chain) or invalid (structurally) — and never fails the resolution.
 */
async function resolveCarriedCredentials(
  vp: W3cPresentation,
  primaryId: string,
  verifiablePublicRegistries: VerifiablePublicRegistry[],
  logger: IVerreLogger,
  skipDigestSRICheck?: boolean,
  ecsEcosystems?: EcsEcosystem[],
  schemaCredentialProof?: SchemaCredentialProofOptions,
): Promise<Pick<PresentationSummary, 'credentials' | 'unresolvableCredentialIds' | 'invalidCredentialIds'>> {
  const all = Array.isArray(vp.verifiableCredential)
    ? vp.verifiableCredential
    : vp.verifiableCredential
      ? [vp.verifiableCredential]
      : []
  const carried = all.filter(vc => vc.type?.includes('VerifiableCredential') && vc.id !== primaryId)

  const credentials: ResolvedCredential[] = []
  const unresolvableCredentialIds: string[] = []
  const invalidCredentialIds: string[] = []

  await Promise.all(
    carried.map(async vc => {
      const vcId = typeof vc.id === 'string' ? vc.id : ''
      try {
        const { credential } = await processCredential(vc, verifiablePublicRegistries, {
          logger,
          skipDigestSRICheck,
          ecsEcosystems,
          schemaCredentialProof,
        })
        credentials.push(credential)
      } catch (error) {
        const code = error instanceof TrustError ? error.metadata.errorCode : undefined
        ;(isUnresolvableCode(code) ? unresolvableCredentialIds : invalidCredentialIds).push(vcId)
      }
    }),
  )

  return { credentials, unresolvableCredentialIds, invalidCredentialIds }
}

/** The [TR-3] options for a configuration, or undefined when the check is skipped. */
const schemaCredentialProofOptions = (
  options: Pick<ResolverConfig, 'didResolver' | 'skipSchemaCredentialProofCheck'>,
): SchemaCredentialProofOptions | undefined =>
  options.skipSchemaCredentialProofCheck
    ? undefined
    : { didResolver: options.didResolver ?? resolverInstance }

/**
 * Verifies the proof of a JSON Schema Credential ([TR-3]: "The VTJSC signature MUST be verified").
 *
 * @param credential - The fetched JSON Schema Credential.
 * @param url - Where it was fetched from, named in the error.
 * @throws {TrustError} `VERIFICATION_FAILED` when the proof is not valid.
 */
async function verifySchemaCredentialProof(
  credential: W3cVerifiableCredential,
  url: string,
  { didResolver }: SchemaCredentialProofOptions,
  logger: IVerreLogger,
): Promise<void> {
  logger.debug('Verifying JsonSchemaCredential proof', { schemaId: url })
  const verification = await verifySignature(credential as W3cJsonLdVerifiableCredential, didResolver, logger)
  if (!verification.result) {
    throw new TrustError(
      TrustErrorCode.VERIFICATION_FAILED,
      `The JSON Schema Credential proof is not valid for ${url}: ${verification.error}`,
    )
  }
}

/**
 * Processes and validates a Verifiable Credential against its declared schema.
 *
 * This function supports two schema types:
 * - 'JsonSchemaCredential': A credential that references another credential as its schema.
 * - 'JsonSchema': A credential that uses a raw JSON Schema for validation.
 *
 * Validation includes:
 * - Checking required fields (`credentialSchema`, `credentialSubject`)
 * - Verifying the schema type
 * - Fetching the schema and subject schema (if needed)
 * - Validating schema integrity via SRI
 * - Validating the credential against the schema definitions
 *
 * @param w3cCredential - The Verifiable Credential to validate.
 * @param verifiablePublicRegistries - The registry public registries URLs used for validation and lookup.
 * @param options - See {@link ProcessCredentialOptions}. When a credential declares a
 * `JsonSchemaCredential`, this function recurses on the *schema* credential and carries the
 * credential originally presented down in `presented`.
 * @returns A Promise resolving to the processed and validated credential.
 * @throws {TrustError} If validation fails due to missing fields, unsupported types, schema mismatch, or integrity check failure.
 */
async function processCredential(
  w3cCredential: W3cVerifiableCredential,
  verifiablePublicRegistries: VerifiablePublicRegistry[],
  options: ProcessCredentialOptions,
): Promise<CredentialResult> {
  const { logger, skipDigestSRICheck = false, ecsEcosystems, schemaCredentialProof, presented } = options
  logger.debug('Processing credential', { id: w3cCredential.id })

  const { schema, subject } = resolveSchemaAndSubject(w3cCredential, logger)
  const id = w3cCredential.id as string

  if (schema.type === 'JsonSchemaCredential') {
    logger.debug('Processing JsonSchemaCredential Processing, fetching it', { schemaId: schema.id })
    const jsonSchemaCredential = await fetchSchemaCredential<W3cVerifiableCredential>(schema.id)
    if (schemaCredentialProof) {
      await verifySchemaCredentialProof(jsonSchemaCredential, schema.id, schemaCredentialProof, logger)
    }
    return processCredential(jsonSchemaCredential, verifiablePublicRegistries, {
      ...options,
      presented: {
        issuer: w3cCredential.issuer as string,
        issuanceDate: normalizeValidityWindow(w3cCredential).validFrom,
        attrs: subject as Record<string, string>,
        credential: presented?.credential ?? w3cCredential,
      },
    })
  }

  if (schema.type === 'JsonSchema') {
    logger.debug('Processing JsonSchema credential')
    const { digestSRI: schemaDigestSRI } = schema as Record<string, any>
    const { digestSRI: subjectDigestSRI } = subject as Record<string, any>
    try {
      // Extract the reference URL from the subject if it contains a JSON Schema reference
      const refUrl = getRefUrl(subject)
      const { api, schemaId, outcome, schemaUrl, adapter, vpr, version } = resolveSchemaRef(
        refUrl,
        verifiablePublicRegistries,
      )
      logger.debug('Schema reference resolved', { api, schemaId, outcome, hasAdapter: !!adapter })

      if (!presented?.issuer || !presented.issuanceDate)
        throw new TrustError(
          TrustErrorCode.NOT_AUTHORIZED,
          `Missing required fields: ${presented?.issuer ? 'validFrom (or issuanceDate)' : 'issuer'}`,
        )
      const { issuer, attrs, credential: source } = presented

      logger.debug('Fetching schemas in parallel')
      // a bundled or cached copy that matches the pinned digest is served without a load; an adapter
      // replaces the HTTP fetch of the subject schema and reports its own failures
      const loadSubjectSchema = adapter ? (url: string) => adapter.fetchSchema(url) : undefined
      const [schemaRawText, subjectSchemaRawText] = await Promise.all([
        fetchSchemaText(schema.id, schemaDigestSRI),
        fetchSchemaText(schemaUrl, subjectDigestSRI, loadSubjectSchema),
      ])

      // issuance evidence derived from the ledger digest, not the credential
      const evidence: Pick<
        ResolvedCredential,
        | 'digestJCS'
        | 'issuedAtTime'
        | 'issuedAtHeight'
        | 'credentialSchemaId'
        | 'ecosystemId'
        | 'ecsSchemaVersion'
        | 'issuerParticipant'
      > = {}
      let subjectParticipants: ParticipantRef[] = []
      if (api && schemaId !== undefined) {
        const credentialSchema = await resolveCredentialSchema(api, schemaId, adapter)
        const digestJCS = computeCredentialDigestJCS(source, credentialSchema.digestAlgorithm)
        const anchored = await resolveAnchoredDigest(api, digestJCS, adapter)
        if (!anchored)
          throw new TrustError(
            TrustErrorCode.NO_ANCHORED_DIGEST,
            `No anchored digest ${digestJCS} was found, the credential has no provable issuance time`,
          )
        const issuerParticipant = await verifyAuthorization(
          api,
          schemaId,
          anchored.created,
          issuer,
          ParticipantRole.ISSUER,
          logger,
          adapter,
        )
        evidence.digestJCS = digestJCS
        evidence.issuedAtTime = anchored.created
        if (anchored.height !== undefined) evidence.issuedAtHeight = anchored.height
        evidence.credentialSchemaId = credentialSchema.id
        evidence.ecosystemId = credentialSchema.ecosystemId
        if (version) evidence.ecsSchemaVersion = version
        evidence.issuerParticipant = toParticipantRef(issuerParticipant)

        const subjectDid = typeof attrs?.id === 'string' ? attrs.id : undefined
        if (subjectDid) {
          // a credential with no anchoring entry contributes no boundary, not a failure
          const anchoring = await fetchParticipantsAt(
            api,
            schemaId,
            subjectDid,
            ParticipantRole.HOLDER,
            anchored.created,
            adapter,
          ).catch(error => {
            logger.warn('Could not resolve the anchoring Participants, expiresAtTime may be later', {
              subjectDid,
              schemaId,
              error,
            })
            return []
          })
          subjectParticipants = anchoring.map(toParticipantRef)
        }
      }

      const schemaData = JSON.parse(schemaRawText)
      const subjectSchema = JSON.parse(subjectSchemaRawText)

      if (!skipDigestSRICheck) {
        verifyDigestSRI(schemaRawText, schemaDigestSRI, logger)
        verifyDigestSRI(subjectSchemaRawText, subjectDigestSRI, logger)
      }

      validateSchemaContent(schemaData, w3cCredential)

      // Validate the credential subject attributes against the JSON schema content
      validateSchemaContent(subjectSchema, attrs)
      const ecs = await identifySchema(
        subjectSchema,
        ecsEcosystems && schemaId !== undefined
          ? { ecsEcosystems, schemaId, vprId: vpr, adapter, logger }
          : undefined,
      )
      const credential: ResolvedCredential = {
        ecs,
        // the VC id, not the subject DID
        id: (typeof source.id === 'string' ? source.id : undefined) ?? id,
        issuer,
        subject: (extractSchema((source as any).credentialSubject) ?? attrs ?? {}) as Record<string, unknown>,
        ...normalizeValidityWindow(source),
        raw: source,
        ...evidence,
        subjectParticipants,
      }
      return { credential, outcome }
    } catch (error) {
      logger.error('Failed to process credential', error)
      // preserve dedicated TrustError codes; only wrap unexpected errors
      if (error instanceof TrustError) throw error
      throw new TrustError(TrustErrorCode.INVALID, `Failed to validate credential: ${error.message}`)
    }
  }
  logger.error('Unsupported schema type', { schemaType: schema.type })
  throw new TrustError(TrustErrorCode.VERIFICATION_FAILED, 'Failed to validate credential')
}

/**
 * Extracts and validates the credential schema and subject from a verifiable credential.
 * Ensures the schema is of a supported type.
 *
 * @param credential - The verifiable credential to extract data from.
 * @returns An object containing the validated schema and subject.
 * @throws TrustError if the schema or subject is missing, or if the schema type is unsupported.
 */
function resolveSchemaAndSubject(credential: W3cVerifiableCredential, logger: IVerreLogger) {
  logger.debug('Resolving schema and subject from credential')

  const schema = extractSchema(credential.credentialSchema)
  const subject = extractSchema(credential.credentialSubject)

  if (!schema || !subject) {
    throw new TrustError(
      TrustErrorCode.NOT_FOUND,
      "Missing 'credentialSchema' or 'credentialSubject' in Verifiable Trust Credential.",
    )
  }

  if (!['JsonSchemaCredential', 'JsonSchema'].includes(schema.type)) {
    throw new TrustError(
      TrustErrorCode.INVALID,
      "Credential schema type must be 'JsonSchemaCredential' or 'JsonSchema'.",
    )
  }

  logger.debug('Schema and subject extracted', { schemaType: schema?.type, hasSubject: !!subject })
  return { schema, subject }
}

/**
 * Extracts the `$ref` value from a subject's `jsonSchema` property, if present.
 *
 * This utility checks whether the given `subject` is an object containing a `jsonSchema`
 * property, and if so, returns the `$ref` string inside it. If the property does not
 * exist or the structure does not match, it returns `undefined`.
 *
 * @param subject - The value to inspect. Can be any type.
 * @returns The `$ref` string if found.
 * @throws {TrustError} If validation fails due to missing fields, unsupported types.
 */
function getRefUrl(subject: W3cCredentialSubject): string {
  if (
    subject &&
    typeof subject === 'object' &&
    'jsonSchema' in subject &&
    (subject as any).jsonSchema?.$ref
  ) {
    return (subject as any).jsonSchema.$ref
  }
  throw new TrustError(
    TrustErrorCode.NOT_SUPPORTED,
    'only `$ref` references are currently supported in schemas',
  )
}

function extractSchema<T>(value?: T | T[]): T | undefined {
  return Array.isArray(value) ? value[0] : value
}

/**
 * Normalises a credential's validity window across credential data model versions.
 *
 * VCDM 2.0 uses `validFrom` / `validUntil`; VCDM 1.1 uses `issuanceDate` / `expirationDate`.
 * Normalising here means consumers never have to branch on the credential version.
 *
 * Absent bounds are omitted rather than set to `undefined`, so a credential without an
 * expiry simply has no `validUntil`.
 *
 * @param credential - The credential to read the window from.
 * @returns The normalised `validFrom` / `validUntil` pair.
 */
function normalizeValidityWindow(credential: W3cVerifiableCredential): {
  validFrom?: string
  validUntil?: string
} {
  const vc = credential as unknown as Record<string, unknown>
  const validFrom = (vc.validFrom ?? vc.issuanceDate) as string | undefined
  const validUntil = (vc.validUntil ?? vc.expirationDate) as string | undefined

  return {
    ...(validFrom ? { validFrom } : {}),
    ...(validUntil ? { validUntil } : {}),
  }
}

/**
 * Attaches per-credential failure detail to an error raised while validating a specific credential.
 *
 * Errors that already carry `failedCredentials` (e.g. signature failures identified per
 * embedded VC) are passed through untouched, so the more precise attribution wins.
 *
 * @param error - The error raised while validating the credential.
 * @param credential - The credential being validated when the error was raised.
 * @returns A `TrustError` carrying the failure detail for this credential.
 */
function toCredentialFailure(error: unknown, credential: W3cVerifiableCredential): TrustError {
  if (error instanceof TrustError && error.failedCredentials) return error

  const message = error instanceof Error ? error.message : String(error)
  const errorCode =
    error instanceof TrustError
      ? (error.metadata.errorCode ?? TrustErrorCode.INVALID)
      : TrustErrorCode.INVALID

  return new TrustError(errorCode, message, [
    {
      id: typeof credential?.id === 'string' ? credential.id : undefined,
      format: CREDENTIAL_FORMAT_LDP_VC,
      error: message,
      errorCode,
    },
  ])
}

async function resolveCredentialSchema(
  api: string,
  schemaId: number,
  adapter?: IRegistryAdapter,
): Promise<CredentialSchemaRef> {
  if (adapter) {
    const found = await adapter.fetchCredentialSchema(schemaId)
    if (!found) throw new TrustError(TrustErrorCode.NOT_FOUND, `Unknown credential schema: ${schemaId}`)
    return found
  }
  const raw = await fetchJson<{
    schema?: { id?: number; ecosystem_id?: number; digest_algorithm?: string; json_schema?: string }
  }>(`${api}/v4/credential-schema/get/${schemaId}`)
  const schema = raw.schema
  if (!schema?.digest_algorithm)
    throw new TrustError(TrustErrorCode.NOT_FOUND, `Unknown credential schema: ${schemaId}`)
  return {
    id: Number(schema.id ?? schemaId),
    ecosystemId: Number(schema.ecosystem_id ?? 0),
    ecosystemDid: '',
    digestAlgorithm: schema.digest_algorithm,
    jsonSchema: schema.json_schema ?? '',
  }
}

async function resolveAnchoredDigest(
  api: string,
  digestJCS: string,
  adapter?: IRegistryAdapter,
): Promise<{ created: string; height?: number } | undefined> {
  if (adapter) return adapter.fetchDigest(digestJCS)
  const digestUrl = `${api}/v4/di/get/${encodeURIComponent(digestJCS)}`
  const response = await fetch(digestUrl)
  if (response.status === 404) return undefined
  if (!response.ok)
    throw new TrustError(
      fetchFailureCode(response.status),
      `Failed to resolve digest from ${digestUrl}: ${response.status} ${response.statusText}`,
    )
  const raw = (await response.json()) as { digest?: { created?: string } }
  return raw.digest?.created ? { created: raw.digest.created } : undefined
}

async function fetchParticipantsAt(
  api: string,
  schemaId: number,
  did: string,
  role: ParticipantRole,
  when: string,
  adapter?: IRegistryAdapter,
): Promise<
  Array<
    Pick<Participant, 'id' | 'role' | 'created' | 'effective_from' | 'effective_until' | 'participant_state'>
  >
> {
  if (adapter) return adapter.listParticipants(schemaId, did, role, when)
  // `when` narrows to entries effective at issuance, so a later grant cannot shadow the covering one
  const participantUrl = `${api}/v4/participant/list?did=${encodeURIComponent(
    did,
  )}&role=${role}&schema_id=${schemaId}&when=${encodeURIComponent(when)}`
  const response = await fetchJson<ParticipantListResponse>(participantUrl)
  return response.participants ?? []
}

/**
 * Verifies that an entity is an authorized Participant for the specified schema
 * and ensures the credential's issuance date is not earlier than the Participant creation date.
 */
async function verifyAuthorization(
  api: string,
  schemaId: number,
  issuanceDate: string,
  did: string,
  role: ParticipantRole,
  logger: IVerreLogger,
  adapter?: IRegistryAdapter,
): Promise<
  Pick<Participant, 'id' | 'role' | 'created' | 'effective_from' | 'effective_until' | 'participant_state'>
> {
  logger.debug('Verifying participant', { schemaId, did, hasAdapter: !!adapter })

  let participants: Pick<
    Participant,
    'id' | 'role' | 'created' | 'effective_from' | 'effective_until' | 'participant_state'
  >[]

  if (adapter) logger.debug('Using registry adapter for participant check', { schemaId, did })
  participants = await fetchParticipantsAt(api, schemaId, did, role, issuanceDate, adapter)

  const issuanceTs = Date.parse(issuanceDate)
  const covering = participants.filter(participant => {
    if (participant.role !== role) return false
    const effectiveFrom = Date.parse(participant.effective_from ?? participant.created)
    const effectiveUntil = participant.effective_until ? Date.parse(participant.effective_until) : Date.now()
    return issuanceTs >= effectiveFrom && issuanceTs <= effectiveUntil
  })

  if (covering.length === 0)
    throw new TrustError(
      TrustErrorCode.NOT_AUTHORIZED,
      `No ${role} Participant effective at ${issuanceDate} was found for the specified DID: ${did} for schema ${schemaId}`,
    )

  // any covering entry authorises the issuance if usable now; a revoked one must not shadow a usable one.
  // later expiry does not invalidate an already-issued credential, every other state does:
  // REPAID reports a slash that may also mask a revocation, FUTURE and INACTIVE were never effective
  const authorized = covering.find(
    participant =>
      participant.participant_state === ParticipantState.ACTIVE ||
      participant.participant_state === ParticipantState.EXPIRED,
  )

  if (!authorized)
    throw new TrustError(
      TrustErrorCode.NOT_AUTHORIZED,
      `Participant for the specified DID: ${did} for schema ${schemaId} is ${covering[0].participant_state ?? 'in an unknown state'}`,
    )

  logger.debug('Participant verified successfully', { did, schemaId })
  return authorized
}
