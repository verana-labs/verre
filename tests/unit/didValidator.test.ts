import { Resolver } from 'did-resolver'
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'

import {
  CREDENTIAL_FORMAT_LDP_VC,
  ECS,
  IRegistryAdapter,
  IVerreLogger,
  ParticipantRole,
  ParticipantState,
  resolveDID,
  TrustErrorCode,
  TrustResolutionOutcome,
} from '../../src'
import { resolverInstance } from '../../src/libraries'
import { clearSchemaCache, InMemoryCache } from '../../src/utils/helper'
import { identifySchema } from '../../src/utils/validateSchema'
import * as signatureVerifier from '../../src/utils/verifier'
import {
  ANCHORED_AT,
  anchorMocks,
  createRegistriesWithAdapter,
  didExtIssuer,
  didSelfIssued,
  fetchMocker,
  mockCredentialSchemaOrg,
  mockCredentialSchemaSer,
  mockDidDocumentSelfIssued,
  mockDidDocumentSelfIssuedExtIssuer,
  mockResolverExtIssuer,
  mockOrgSchema,
  mockOrgSchemaWithoutIssuer,
  mockOrgVc,
  mockOrgVcWithoutIssuer,
  mockResolverSelfIssued,
  mockServiceSchemaExtIssuer,
  mockServiceExtIssuerVc,
  mockServiceSchemaSelfIssued,
  mockServiceVcSelfIssued,
  mockW3cJsonSchemaV2,
  ok,
  participantListUrl,
  setupAgent,
  verifiablePublicRegistries,
  mockParticipant,
  IDX,
  W3C_META_DIGEST,
  W3C_META_URL,
} from '../__mocks__'

const mockResolversByDid: Record<string, any> = {
  [didExtIssuer]: { ...mockResolverExtIssuer },
  [didSelfIssued]: { ...mockResolverSelfIssued },
}

// deliberately different from any credential's issuanceDate, so a test can prove the ledger
// instant is what reaches the participant lookup
const LEDGER_ANCHORED_AT = '2023-05-05T00:00:00.000Z'

// [IDX-VT-EVAL-1] resolution demands a ledger-anchored digest for every fixture credential
const ALL_ANCHOR_MOCKS = anchorMocks(
  [12345678, 12345671, 12345673],
  [
    mockServiceVcSelfIssued.verifiableCredential[0],
    mockOrgVc.verifiableCredential[0],
    mockOrgVcWithoutIssuer.verifiableCredential[0],
    mockServiceExtIssuerVc.verifiableCredential[0],
  ],
)

const rateLimited = { ok: false, status: 429, data: 'Too Many Requests' }
const w3cMetaOk = ok(mockW3cJsonSchemaV2)

// the mocks of a self-issued resolution, with the schema credentials and the W3C meta-schema a case supplies
const selfIssuedMocks = (
  serviceSchema: unknown = mockServiceSchemaSelfIssued,
  orgSchema: unknown = mockOrgSchema,
  w3cMetaSchema: { ok: boolean; status: number; data: unknown } = w3cMetaOk,
) => ({
  ...ALL_ANCHOR_MOCKS,
  'https://example.com/vp-ser-self-issued': ok(mockServiceVcSelfIssued),
  'https://example.com/vp-org': ok(mockOrgVc),
  'https://ecs-trust-registry/service-credential-schema-credential.json': ok(serviceSchema),
  'https://ecs-trust-registry/org-credential-schema-credential.json': ok(orgSchema),
  [W3C_META_URL]: w3cMetaSchema,
  [`${IDX}/v4/credential-schema/js/12345671`]: ok(mockCredentialSchemaOrg),
  [`${IDX}/v4/credential-schema/js/12345678`]: ok(mockCredentialSchemaSer),
  'https://example.com/trust-registry': ok({}),
  [participantListUrl(didSelfIssued, 'ISSUER', 12345678)]: ok(mockParticipant),
  [participantListUrl(didSelfIssued, 'ISSUER', 12345671)]: ok(mockParticipant),
})

// the mocks of a resolution whose service credential comes from an external issuer
const extIssuerMocks = () => ({
  ...ALL_ANCHOR_MOCKS,
  'https://example.com/vp-ser-self-issued': ok(mockServiceVcSelfIssued),
  'https://example.com/vp-ser-ext-issued': ok(mockServiceExtIssuerVc),
  'https://example.com/vp-org': ok(mockOrgVcWithoutIssuer),
  'https://ecs-trust-registry/service-credential-schema-credential.json': ok(mockServiceSchemaSelfIssued),
  'https://ecs-trust-registry/service-ext-issuer-credential-schema-credential.json':
    ok(mockServiceSchemaExtIssuer),
  'https://ecs-trust-registry/org-credential-schema-credential.json': ok(mockOrgSchemaWithoutIssuer),
  [W3C_META_URL]: w3cMetaOk,
  [`${IDX}/v4/credential-schema/js/12345673`]: ok(mockCredentialSchemaOrg),
  [`${IDX}/v4/credential-schema/js/12345678`]: ok(mockCredentialSchemaSer),
  [participantListUrl(didSelfIssued, 'ISSUER', 12345678)]: ok(mockParticipant),
  [participantListUrl(didSelfIssued, 'ISSUER', 12345673)]: ok(mockParticipant),
})

// the mocks of a resolution through a registry adapter: no indexer schema or participant URLs
const adapterMocks = {
  ...ALL_ANCHOR_MOCKS,
  'https://example.com/vp-ser-self-issued': ok(mockServiceVcSelfIssued),
  'https://example.com/vp-ser-ext-issued': ok(mockServiceExtIssuerVc),
  'https://example.com/vp-org': ok(mockOrgVc),
  'https://ecs-trust-registry/service-credential-schema-credential.json': ok(mockServiceSchemaSelfIssued),
  'https://ecs-trust-registry/service-ext-issuer-credential-schema-credential.json':
    ok(mockServiceSchemaExtIssuer),
  'https://ecs-trust-registry/org-credential-schema-credential.json': ok(mockOrgSchema),
  [W3C_META_URL]: w3cMetaOk,
}

const fetchSubjectSchema = async (url: string) => {
  if (url.includes('12345678')) return JSON.stringify(mockCredentialSchemaSer)
  if (url.includes('12345671')) return JSON.stringify(mockCredentialSchemaOrg)
  throw new Error(`Unexpected schema URL in adapter: ${url}`)
}

const activeIssuer = {
  id: 1,
  role: ParticipantRole.ISSUER,
  created: '2000-11-18T15:26:01.487Z',
  participant_state: ParticipantState.ACTIVE,
}

/** Registries with an adapter that authorises the fixtures; a case overrides the methods it is about. */
const adapterRegistries = ({
  ecosystemBySchemaId = {},
  ...overrides
}: Partial<IRegistryAdapter> & { ecosystemBySchemaId?: Record<string, string> } = {}) =>
  createRegistriesWithAdapter({
    fetchSchema: fetchSubjectSchema,
    listParticipants: async () => [activeIssuer],
    fetchDigest: async () => ({ created: ANCHORED_AT }),
    fetchCredentialSchema: async (schemaId: number) => ({
      id: Number(schemaId),
      ecosystemId: 1,
      ecosystemDid: ecosystemBySchemaId[schemaId] ?? 'did:example:ecosystem',
      digestAlgorithm: 'sha384',
      jsonSchema: '',
    }),
    ...overrides,
  })

/** The resolved credential that a fixture presentation carries, issued by the self-issued DID. */
const resolvedCredential = (ecs: ECS, vp: typeof mockServiceVcSelfIssued) => {
  const vc = vp.verifiableCredential[0]
  return expect.objectContaining({
    ecs,
    id: vc.id,
    issuer: didSelfIssued,
    subject: expect.objectContaining(vc.credentialSubject),
    validFrom: vc.issuanceDate,
    validUntil: vc.expirationDate,
    raw: vc,
  })
}

const useMockedResolution = () => {
  beforeEach(() => {
    // the fixture credentials carry no real signature
    vi.spyOn(signatureVerifier, 'verifySignature').mockResolvedValue({ result: true })
    vi.spyOn(Resolver.prototype, 'resolve').mockImplementation(async (did: string) => mockResolversByDid[did])
    fetchMocker.enable()
  })

  afterEach(() => {
    fetchMocker.reset()
    fetchMocker.disable()
    vi.clearAllMocks()
    vi.useRealTimers()
    resolverInstance.clear()
    clearSchemaCache()
  })
}

describe('DidValidator', () => {
  describe('resolver method in mocked environment', () => {
    useMockedResolution()

    it('should work correctly when the issuer is equal to "did" over testing network.', async () => {
      fetchMocker.setMockResponses(selfIssuedMocks())

      const result = await resolveDID(didSelfIssued, {
        verifiablePublicRegistries,
      })
      const resolveSpy = vi.mocked(Resolver.prototype.resolve)
      expect(resolveSpy).toHaveBeenCalledWith(didSelfIssued)
      expect(resolveSpy).toHaveBeenCalledTimes(1)
      expect(result).toEqual(
        expect.objectContaining({
          verified: true,
          outcome: TrustResolutionOutcome.VERIFIED,
          ...mockDidDocumentSelfIssued,
          service: resolvedCredential(ECS.SERVICE, mockServiceVcSelfIssued),
          serviceProvider: resolvedCredential(ECS.ORG, mockOrgVc),
        }),
      )
    })

    it('serves the bundled W3C meta-schema when w3.org rate-limits the request', async () => {
      // the digest that a Verifiable Trust JSON Schema Credential pins for the W3C document
      const pinBundled = <T extends { credentialSchema: Record<string, unknown> }>(vc: T): T => ({
        ...vc,
        credentialSchema: { ...vc.credentialSchema, digestSRI: W3C_META_DIGEST },
      })
      fetchMocker.setMockResponses(
        selfIssuedMocks(pinBundled(mockServiceSchemaSelfIssued), pinBundled(mockOrgSchema), rateLimited),
      )

      const result = await resolveDID(didSelfIssued, { verifiablePublicRegistries })

      expect(result.verified).toBe(true)
      expect(result.outcome).toBe(TrustResolutionOutcome.VERIFIED)
      expect(result.service?.ecs).toBe(ECS.SERVICE)
      expect(result.serviceProvider?.ecs).toBe(ECS.ORG)
      expect(global.fetch).not.toHaveBeenCalledWith(W3C_META_URL)
    })

    describe('[TR-3] JSON Schema Credential proof', () => {
      const isSchemaCredential = (document: unknown) =>
        Array.isArray((document as { type?: unknown })?.type) &&
        (document as { type: string[] }).type.includes('JsonSchemaCredential')
      const schemaCredentialsVerified = () =>
        vi
          .mocked(signatureVerifier.verifySignature)
          .mock.calls.map(([document]) => document)
          .filter(isSchemaCredential)
          .map(vc => (vc as { id: string }).id)
          .sort()

      it('verifies the proof of every schema credential met by default', async () => {
        fetchMocker.setMockResponses(selfIssuedMocks())

        const result = await resolveDID(didSelfIssued, { verifiablePublicRegistries })

        expect(result.outcome).toBe(TrustResolutionOutcome.VERIFIED)
        expect(schemaCredentialsVerified()).toEqual([mockOrgSchema.id, mockServiceSchemaSelfIssued.id].sort())
      })

      it('skips it when skipSchemaCredentialProofCheck is set', async () => {
        fetchMocker.setMockResponses(selfIssuedMocks())

        const result = await resolveDID(didSelfIssued, {
          verifiablePublicRegistries,
          skipSchemaCredentialProofCheck: true,
        })

        expect(result.outcome).toBe(TrustResolutionOutcome.VERIFIED)
        expect(schemaCredentialsVerified()).toEqual([])
      })

      it('fails the resolution when a schema credential proof is not valid', async () => {
        vi.mocked(signatureVerifier.verifySignature).mockImplementation(async document =>
          isSchemaCredential(document)
            ? { result: false, error: 'ML-DSA-44 signature verification failed' }
            : { result: true },
        )
        fetchMocker.setMockResponses(selfIssuedMocks())

        const result = await resolveDID(didSelfIssued, { verifiablePublicRegistries })

        expect(result.verified).toBe(false)
        expect(result.outcome).toBe(TrustResolutionOutcome.INVALID)
        expect(result.failedCredentials).toEqual(
          expect.arrayContaining([
            expect.objectContaining({
              errorCode: TrustErrorCode.VERIFICATION_FAILED,
              error: expect.stringContaining('The JSON Schema Credential proof is not valid for'),
            }),
          ]),
        )
      })
    })

    it('reports a rate-limited schema fetch as unavailable, so the caller can retry', async () => {
      // the credentials pin the digest of the mocked document, so the bundled copy does not apply
      fetchMocker.setMockResponses(selfIssuedMocks(mockServiceSchemaSelfIssued, mockOrgSchema, rateLimited))

      const result = await resolveDID(didSelfIssued, { verifiablePublicRegistries })

      expect(result.verified).toBe(false)
      expect(result.outcome).toBe(TrustResolutionOutcome.INVALID)
      expect(result.failedCredentials).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            errorCode: TrustErrorCode.UNAVAILABLE,
            error: expect.stringContaining('429'),
          }),
        ]),
      )
      expect(
        result.failedCredentials?.some(failure => failure.errorCode === TrustErrorCode.INVALID_REQUEST),
      ).toBe(false)
    })

    it('reports a rate-limited VP endpoint as unavailable, so the caller can retry', async () => {
      fetchMocker.setMockResponses({
        ...selfIssuedMocks(),
        'https://example.com/vp-ser-self-issued': rateLimited,
      })

      const result = await resolveDID(didSelfIssued, { verifiablePublicRegistries })

      expect(result.verified).toBe(false)
      expect(result.failedCredentials).toEqual([
        expect.objectContaining({
          errorCode: TrustErrorCode.UNAVAILABLE,
          error: expect.stringContaining('429'),
        }),
      ])
    })

    it('fetches a JSON Schema Credential once across resolutions', async () => {
      fetchMocker.setMockResponses(selfIssuedMocks())
      const schemaCredentialUrl = 'https://ecs-trust-registry/service-credential-schema-credential.json'
      const requestsTo = (url: string) =>
        vi.mocked(global.fetch).mock.calls.filter(([target]) => target === url).length

      const first = await resolveDID(didSelfIssued, { verifiablePublicRegistries })
      const second = await resolveDID(didSelfIssued, { verifiablePublicRegistries })

      expect(first.verified).toBe(true)
      expect(second.verified).toBe(true)
      expect(requestsTo(schemaCredentialUrl)).toBe(1)
      // the VP endpoint is not cached: each resolution reads the current presentation
      expect(requestsTo('https://example.com/vp-ser-self-issued')).toBe(2)
    })

    it('should report which credentials failed validation, not just an overall outcome.', async () => {
      vi.spyOn(signatureVerifier, 'verifySignature').mockResolvedValue({
        result: false,
        error: 'Ed25519 signature verification failed',
        failedCredentials: [
          {
            id: 'https://example.tr/credentials/OrganizationJsonSchemaCredential',
            format: CREDENTIAL_FORMAT_LDP_VC,
            error: 'Ed25519 signature verification failed',
            errorCode: TrustErrorCode.VERIFICATION_FAILED,
          },
        ],
      })
      fetchMocker.setMockResponses({
        ...ALL_ANCHOR_MOCKS,
        'https://example.com/vp-ser-self-issued': ok(mockServiceVcSelfIssued),
        'https://example.com/vp-org': ok(mockOrgVc),
      })

      const result = await resolveDID(didSelfIssued, { verifiablePublicRegistries })

      expect(result.verified).toBe(false)
      expect(result.outcome).toBe(TrustResolutionOutcome.INVALID)
      expect(result.metadata?.errorMessage).toBeDefined()

      expect(result.failedCredentials).toHaveLength(2)
      expect(result.failedCredentials?.[0]).toEqual({
        id: 'https://example.tr/credentials/OrganizationJsonSchemaCredential',
        format: CREDENTIAL_FORMAT_LDP_VC,
        error: 'Ed25519 signature verification failed',
        errorCode: TrustErrorCode.VERIFICATION_FAILED,
      })
    })

    const expectExtIssuerResolution = (result: Awaited<ReturnType<typeof resolveDID>>) => {
      const resolveSpy = vi.mocked(Resolver.prototype.resolve)
      expect(resolveSpy).toHaveBeenCalledWith(didExtIssuer)
      expect(resolveSpy).toHaveBeenCalledWith(didSelfIssued)
      expect(resolveSpy).toHaveBeenCalledTimes(2)
      expect(result).toEqual(
        expect.objectContaining({
          verified: true,
          outcome: TrustResolutionOutcome.VERIFIED,
          ...mockDidDocumentSelfIssuedExtIssuer,
          service: resolvedCredential(ECS.SERVICE, mockServiceExtIssuerVc),
          serviceProvider: resolvedCredential(ECS.ORG, mockOrgVcWithoutIssuer),
        }),
      )
    }

    it('should work correctly when the issuer is not "did" without params.', async () => {
      fetchMocker.setMockResponses(extIssuerMocks())

      const result = await resolveDID(didExtIssuer, { verifiablePublicRegistries })
      expectExtIssuerResolution(result)
    })

    it('should work correctly when the issuer is not "did" with different verifiablePublicRegistries.', async () => {
      fetchMocker.setMockResponses(extIssuerMocks())

      const result = await resolveDID(didExtIssuer, {
        verifiablePublicRegistries,
      })
      expectExtIssuerResolution(result)

      // Add digest verification failure scenario
      const verifyDigestSRISpy = vi.spyOn(signatureVerifier, 'verifyDigestSRI')
      await resolveDID(didExtIssuer, {
        verifiablePublicRegistries,
        skipDigestSRICheck: true,
      })
      expect(verifyDigestSRISpy).not.toHaveBeenCalled()
    })
  })

  describe('registry adapter', () => {
    useMockedResolution()

    beforeEach(() => {
      // a copy, so that addMockResponse in one case does not change the shared mocks
      fetchMocker.setMockResponses({ ...adapterMocks })
    })

    it('should call adapter methods instead of HTTP for schema and permission', async () => {
      const mockLogger: IVerreLogger = {
        debug: vi.fn(),
        info: vi.fn(),
        warn: vi.fn(),
        error: vi.fn(),
      }
      const fetchSchemaSpy = vi.fn(fetchSubjectSchema)
      const fetchParticipantSpy = vi.fn(async () => [activeIssuer])

      const result = await resolveDID(didSelfIssued, {
        verifiablePublicRegistries: adapterRegistries({
          fetchSchema: fetchSchemaSpy,
          listParticipants: fetchParticipantSpy,
          fetchDigest: async () => ({ created: LEDGER_ANCHORED_AT }),
        }),
        skipDigestSRICheck: true,
        logger: mockLogger,
      })

      expect(result.verified).toBe(true)
      expect(result.outcome).toBe(TrustResolutionOutcome.VERIFIED)

      // Adapter methods were invoked — no HTTP to the indexer
      expect(fetchSchemaSpy).toHaveBeenCalled()
      expect(fetchParticipantSpy).toHaveBeenCalledWith(
        expect.anything(),
        didSelfIssued,
        ParticipantRole.ISSUER,
        LEDGER_ANCHORED_AT,
      )

      // Logger confirms the adapter path was taken
      expect(mockLogger.debug).toHaveBeenCalledWith(
        'Using registry adapter for participant check',
        expect.objectContaining({ schemaId: expect.any(Number), did: didSelfIssued }),
      )
    })

    it('loads a subject schema through the adapter once across resolutions', async () => {
      const fetchSchemaSpy = vi.fn(fetchSubjectSchema)
      const registriesWithAdapter = adapterRegistries({
        fetchSchema: fetchSchemaSpy,
        fetchDigest: async () => ({ created: LEDGER_ANCHORED_AT }),
      })

      const first = await resolveDID(didSelfIssued, {
        verifiablePublicRegistries: registriesWithAdapter,
        skipDigestSRICheck: true,
      })
      const second = await resolveDID(didSelfIssued, {
        verifiablePublicRegistries: registriesWithAdapter,
        skipDigestSRICheck: true,
      })

      expect(first.verified).toBe(true)
      expect(second.verified).toBe(true)
      // one load per schema URL: the service schema and the organization schema
      expect(fetchSchemaSpy).toHaveBeenCalledTimes(2)
    })

    it('classifies ECS only for allowlisted ecosystems, including the external issuer path', async () => {
      const trusted = { did: 'did:example:ecosystem', vpr: 'vpr:verana:vna-testnet-1' }

      const allowed = await resolveDID(didSelfIssued, {
        verifiablePublicRegistries: adapterRegistries({
          ecosystemBySchemaId: { '12345678': trusted.did, '12345671': trusted.did },
        }),
        skipDigestSRICheck: true,
        ecsEcosystems: [trusted],
      })
      expect(allowed.verified).toBe(true)
      expect(allowed.service?.ecs).toBe(ECS.SERVICE)

      const denied = await resolveDID(didSelfIssued, {
        verifiablePublicRegistries: adapterRegistries({
          ecosystemBySchemaId: { '12345678': 'did:example:rogue', '12345671': 'did:example:rogue' },
        }),
        skipDigestSRICheck: true,
        ecsEcosystems: [trusted],
      })
      expect(denied.verified).toBe(false)

      // the external issuer is resolved through a nested call: the allowlist must reach it too
      const deniedExternal = await resolveDID(didExtIssuer, {
        verifiablePublicRegistries: adapterRegistries({
          ecosystemBySchemaId: { '12345678': trusted.did, '12345671': 'did:example:rogue' },
        }),
        skipDigestSRICheck: true,
        ecsEcosystems: [trusted],
      })
      expect(deniedExternal.serviceProvider).toBeUndefined()
    })

    it('rejects a credential issued after the participant window ends', async () => {
      vi.setSystemTime(new Date('2020-01-01T00:00:00Z'))

      const result = await resolveDID(didSelfIssued, {
        verifiablePublicRegistries: adapterRegistries(),
        skipDigestSRICheck: true,
      })
      expect(result.verified).toBe(false)
    })

    it('fails a credential whose digest was never anchored on the ledger', async () => {
      const result = await resolveDID(didSelfIssued, {
        verifiablePublicRegistries: adapterRegistries({ fetchDigest: async () => undefined }),
        skipDigestSRICheck: true,
      })

      expect(result.verified).toBe(false)
      expect(result.metadata?.errorMessage).toContain('no provable issuance time')
    })

    it('surfaces the VPR evidence on each resolved credential (Scope B)', async () => {
      const result = await resolveDID(didSelfIssued, {
        verifiablePublicRegistries: adapterRegistries(),
        skipDigestSRICheck: true,
      })

      expect(result.verified).toBe(true)
      // the service self-issued this credential
      expect(result.anchorPattern).toBe('self')

      const service = result.service!
      // id is the VC id, no longer shadowed by the subject DID
      expect(service.id).toBe(mockServiceVcSelfIssued.verifiableCredential[0].id)
      expect(service.subject.id).toBe(mockServiceVcSelfIssued.verifiableCredential[0].credentialSubject.id)
      expect(service.id).not.toBe(service.subject.id)
      // EVAL-1 evidence gathered on the way
      expect(service.digestJCS).toEqual(expect.any(String))
      expect(service.issuedAtTime).toBe(ANCHORED_AT)
      expect(service.credentialSchemaId).toEqual(expect.any(Number))
      expect(service.ecosystemId).toBe(1)
      expect(service.issuerParticipant).toEqual(
        expect.objectContaining({ id: 1, role: ParticipantRole.ISSUER }),
      )
      expect(Array.isArray(service.subjectParticipants)).toBe(true)

      // the linked VPs are surfaced so consumers do not re-fetch them
      expect(result.presentations?.length).toBeGreaterThan(0)
      expect(result.presentations?.[0]).toEqual(
        expect.objectContaining({
          serviceId: expect.any(String),
          endpoint: expect.any(String),
          credentials: expect.arrayContaining([service]),
        }),
      )
    })

    it('surfaces carried credentials and classifies the ones that fail (Scope B)', async () => {
      const carriedInvalid = {
        id: 'urn:vc:carried-invalid',
        type: ['VerifiableCredential', 'ExampleBadge'],
        issuer: didSelfIssued,
        issuanceDate: '2024-01-01T00:00:00Z',
        credentialSchema: { id: 'https://example.com/unsupported', type: 'UnsupportedSchemaType' },
        credentialSubject: { id: 'did:example:holder' },
      }
      const vpWithCarried = {
        ...mockServiceVcSelfIssued,
        verifiableCredential: [mockServiceVcSelfIssued.verifiableCredential[0], carriedInvalid],
      }
      fetchMocker.addMockResponse('https://example.com/vp-ser-self-issued', ok(vpWithCarried))

      const result = await resolveDID(didSelfIssued, {
        verifiablePublicRegistries: adapterRegistries(),
        skipDigestSRICheck: true,
      })

      // the carried failure must not affect the verdict [IDX-VT-EVAL-1]
      expect(result.verified).toBe(true)

      const servicePresentation = result.presentations?.find(presentation =>
        presentation.credentials.some(credential => credential.ecs === ECS.SERVICE),
      )
      // the primary ECS credential is surfaced alongside the VP's carried contents
      expect(servicePresentation?.credentials.some(credential => credential.ecs === ECS.SERVICE)).toBe(true)
      expect(servicePresentation?.invalidCredentialIds).toContain('urn:vc:carried-invalid')
    })

    it('prefers an ACTIVE Participant over a revoked one covering the same instant', async () => {
      const registries = adapterRegistries({
        // the revoked entry is returned BEFORE the active one, both covering the issuance instant
        listParticipants: async (_schemaId, _did, role) =>
          role === ParticipantRole.ISSUER
            ? [
                {
                  id: 4,
                  role: ParticipantRole.ISSUER,
                  created: '2000-01-01T00:00:00Z',
                  effective_from: '2000-01-01T00:00:00Z',
                  participant_state: ParticipantState.REVOKED,
                },
                {
                  id: 45,
                  role: ParticipantRole.ISSUER,
                  created: '2000-01-01T00:00:00Z',
                  effective_from: '2000-01-01T00:00:00Z',
                  participant_state: ParticipantState.ACTIVE,
                },
              ]
            : [],
      })

      const result = await resolveDID(didSelfIssued, {
        verifiablePublicRegistries: registries,
        skipDigestSRICheck: true,
      })

      // the active entry authorises the issuance even though the revoked one is listed first
      expect(result.verified).toBe(true)
      expect(result.service?.issuerParticipant?.id).toBe(45)
    })

    it('surfaces a failed ECS credential per-VP instead of collapsing the resolution (Level 2)', async () => {
      const registries = adapterRegistries({
        // the ORG issuer (schema 12345671) is revoked; the SERVICE issuer (12345678) is active
        listParticipants: async (schemaId, _did, role) => {
          if (role !== ParticipantRole.ISSUER) return []
          return String(schemaId) === '12345671'
            ? [
                {
                  id: 4,
                  role: ParticipantRole.ISSUER,
                  created: '2000-01-01T00:00:00Z',
                  participant_state: ParticipantState.REVOKED,
                },
              ]
            : [
                {
                  id: 1,
                  role: ParticipantRole.ISSUER,
                  created: '2000-01-01T00:00:00Z',
                  participant_state: ParticipantState.ACTIVE,
                },
              ]
        },
      })

      const result = await resolveDID(didSelfIssued, {
        verifiablePublicRegistries: registries,
        skipDigestSRICheck: true,
      })

      // the ORG anchor failed → not trusted, but the resolution did not collapse
      expect(result.verified).toBe(false)
      // the SERVICE credential that resolved is still surfaced
      expect(result.service?.ecs).toBe(ECS.SERVICE)
      expect(result.serviceProvider).toBeUndefined()
      // the failed ORG credential is attributed to its own VP, not dropped
      const failedVp = result.presentations?.find(
        presentation =>
          presentation.unresolvableCredentialIds.length > 0 || presentation.invalidCredentialIds.length > 0,
      )
      expect(failedVp).toBeDefined()
      expect(result.failedCredentials?.some(f => f.errorCode === TrustErrorCode.NOT_AUTHORIZED)).toBe(true)
    })

    it('takes expiresAtTime from the HOLDER entries anchoring the credential', async () => {
      const HOLDER_EFFECTIVE_UNTIL = '2025-01-01T00:00:00.000Z'
      const registries = adapterRegistries({
        listParticipants: async (_schemaId, _did, role) =>
          role === ParticipantRole.HOLDER
            ? [
                {
                  id: 2,
                  role: ParticipantRole.HOLDER,
                  created: '2000-11-18T15:26:01.487Z',
                  effective_until: HOLDER_EFFECTIVE_UNTIL,
                  participant_state: ParticipantState.ACTIVE,
                },
              ]
            : [{ ...activeIssuer, effective_until: '2099-01-01T00:00:00.000Z' }],
      })

      const result = await resolveDID(didSelfIssued, {
        verifiablePublicRegistries: registries,
        skipDigestSRICheck: true,
      })

      expect(result.expiresAtTime).toBe(HOLDER_EFFECTIVE_UNTIL)
    })

    it('does not serve a cached resolution to a caller using a different allowlist', async () => {
      const cache = new InMemoryCache()
      const registries = adapterRegistries({
        ecosystemBySchemaId: { '12345678': 'did:example:rogue', '12345671': 'did:example:rogue' },
      })

      const open = await resolveDID(didSelfIssued, {
        verifiablePublicRegistries: registries,
        skipDigestSRICheck: true,
        cache,
      })
      expect(open.verified).toBe(true)

      const restricted = await resolveDID(didSelfIssued, {
        verifiablePublicRegistries: registries,
        skipDigestSRICheck: true,
        cache,
        ecsEcosystems: [{ did: 'did:example:ecosystem', vpr: 'vpr:verana:vna-testnet-1' }],
      })
      expect(restricted.verified).toBe(false)
    })

    it.each([
      ParticipantState.SLASHED,
      ParticipantState.REVOKED,
      ParticipantState.REPAID,
      ParticipantState.FUTURE,
      ParticipantState.INACTIVE,
      undefined,
    ])('rejects a participant reported as %s', async state => {
      const result = await resolveDID(didSelfIssued, {
        verifiablePublicRegistries: adapterRegistries({
          listParticipants: async () => [{ ...activeIssuer, participant_state: state }],
        }),
        skipDigestSRICheck: true,
      })
      expect(result.verified).toBe(false)
    })

    it('fails loudly when an allowlist is configured without a registry adapter', async () => {
      await expect(
        identifySchema(mockCredentialSchemaSer, {
          ecsEcosystems: [{ did: 'did:example:ecosystem', vpr: 'vpr:verana:vna-testnet-1' }],
          schemaId: '12345678',
          vprId: 'https://vpr-hostname/vpr',
        }),
      ).rejects.toThrow('requires a registry adapter')
    })
  })

  describe('resolver method with fully askar initialized agent', () => {
    it('should resolve a did:web using an agent with Askar in-memory wallet', async () => {
      const agent = await setupAgent({ name: 'InMemoryTestAgent' })

      const did = 'did:web:example.com'
      const result = await resolveDID(did, {})

      // Validate result
      expect(result).toHaveProperty('didDocument')
      expect(result.verified).toBe(false)
      expect(result.outcome).toBe(TrustResolutionOutcome.INVALID)

      // Clean up
      await agent.shutdown()
      await agent.modules.askar.deleteStore()
    })
  })
})
