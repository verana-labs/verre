import { Resolver } from 'did-resolver'
import { resolveDID as resolveWebVh } from 'didwebvh-ts'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { resolveDID, TrustErrorCode } from '../../src'
import { resolverInstance } from '../../src/libraries'
import { baseResolver } from '../../src/libraries/did-resolver'
import { computeCredentialDigestJCS } from '../../src/utils/credentialDigest'
import { clearSchemaCache } from '../../src/utils/helper'
import * as signatureVerifier from '../../src/utils/verifier'
import {
  didExtIssuer,
  didSelfIssued,
  fetchMocker,
  mockCredentialSchemaSer,
  mockParticipant,
  mockResolverExtIssuer,
  mockServiceExtIssuerVc,
  mockServiceSchemaExtIssuer,
  mockW3cJsonSchemaV2,
  verifiablePublicRegistries,
} from '../__mocks__'

vi.mock('didwebvh-ts', () => ({ resolveDID: vi.fn() }))

const IDX = 'https://idx.testnet.verana.network'
const ANCHORED_AT = '2024-02-08T18:38:46+01:00'
const originalFetch = global.fetch

/** Serves each URL with the response that the route gives, or throws when the route is an Error. */
function stubFetch(routes: Record<string, number | object | Error>) {
  global.fetch = vi.fn(async (input: string | URL | Request) => {
    const route = routes[String(input)]
    if (route instanceof Error) throw route
    if (typeof route === 'number') return new Response('{}', { status: route })
    return new Response(JSON.stringify(route ?? {}), { status: route ? 200 : 404 })
  }) as typeof fetch
}

const errorCodeOf = async (did: string) => (await resolveDID(did, {})).metadata?.errorCode

describe('a DID document that does not answer', () => {
  afterEach(() => {
    global.fetch = originalFetch
    vi.restoreAllMocks()
    resolverInstance.clear()
    clearSchemaCache()
  })

  describe('did:web with the default resolver', () => {
    const did = 'did:web:peer.example.com'
    const url = 'https://peer.example.com/.well-known/did.json'

    it.each([503, 429])('gives unavailable for an HTTP %i', async status => {
      stubFetch({ [url]: status })

      const resolution = await baseResolver.resolve(did)
      expect(resolution.didResolutionMetadata.error).toBe('internalError')
      expect(resolution.didResolutionMetadata.message).toContain(`HTTP ${status}`)
      expect(await errorCodeOf(did)).toBe(TrustErrorCode.UNAVAILABLE)
    })

    it('gives unavailable when the request fails on the network', async () => {
      stubFetch({ [url]: new TypeError('fetch failed') })

      expect(await errorCodeOf(did)).toBe(TrustErrorCode.UNAVAILABLE)
    })

    it('gives unavailable when the connection drops during the download', async () => {
      const dropped = new ReadableStream({
        start: controller => controller.error(new TypeError('terminated')),
      })
      global.fetch = vi.fn(async () => new Response(dropped, { status: 200 })) as typeof fetch

      expect(await errorCodeOf(did)).toBe(TrustErrorCode.UNAVAILABLE)
    })

    it('keeps not_found for a document that is not JSON', async () => {
      global.fetch = vi.fn(async () => new Response('<html>', { status: 200 })) as typeof fetch

      expect(await errorCodeOf(did)).toBe(TrustErrorCode.NOT_FOUND)
    })

    it.each([
      ['an HTTP 404', 404],
      ['an HTTP 403', 403],
      ['a document with another id', { id: 'did:web:other.example.com' }],
    ])('keeps not_found for %s', async (_, route) => {
      stubFetch({ [url]: route })

      expect(await errorCodeOf(did)).toBe(TrustErrorCode.NOT_FOUND)
    })

    it('keeps the cause of each resolution when two run at the same time', async () => {
      stubFetch({
        'https://down.example.com/.well-known/did.json': 503,
        'https://absent.example.com/.well-known/did.json': 404,
      })

      const [down, absent] = await Promise.all([
        errorCodeOf('did:web:down.example.com'),
        errorCodeOf('did:web:absent.example.com'),
      ])
      expect(down).toBe(TrustErrorCode.UNAVAILABLE)
      expect(absent).toBe(TrustErrorCode.NOT_FOUND)
    })
  })

  describe('did:webvh with the default resolver', () => {
    const did = 'did:webvh:QmScid:peer.example.com'

    it.each([
      ['HTTP error! status: 503', TrustErrorCode.UNAVAILABLE],
      ['fetch failed', TrustErrorCode.UNAVAILABLE],
      ['terminated', TrustErrorCode.UNAVAILABLE],
      ['HTTP error! status: 404', TrustErrorCode.NOT_FOUND],
    ])('maps the failure "%s" to %s', async (detail, code) => {
      vi.mocked(resolveWebVh).mockResolvedValue({
        did,
        doc: null,
        meta: { error: 'INVALID_DID', problemDetails: { detail } },
      } as never)

      expect(await errorCodeOf(did)).toBe(code)
    })
  })

  describe('with a resolver of the caller', () => {
    const did = 'did:web:peer.example.com'

    it.each([
      ['internalError', TrustErrorCode.UNAVAILABLE],
      ['notFound', TrustErrorCode.NOT_FOUND],
    ])('maps the resolution error %s to %s', async (error, code) => {
      vi.spyOn(Resolver.prototype, 'resolve').mockResolvedValue({
        didDocument: null,
        didDocumentMetadata: {},
        didResolutionMetadata: { error },
      })

      expect(await errorCodeOf(did)).toBe(code)
    })

    it('gives unavailable when the resolver throws', async () => {
      vi.spyOn(Resolver.prototype, 'resolve').mockRejectedValue(new Error('socket hang up'))

      expect(await errorCodeOf(did)).toBe(TrustErrorCode.UNAVAILABLE)
    })
  })

  describe('the issuer of a delegated service credential', () => {
    beforeEach(() => {
      vi.spyOn(signatureVerifier, 'verifySignature').mockResolvedValue({ result: true })
      fetchMocker.enable()
    })

    afterEach(() => {
      fetchMocker.reset()
      fetchMocker.disable()
    })

    it('gives unavailable when the issuer does not answer', async () => {
      vi.spyOn(Resolver.prototype, 'resolve').mockImplementation(async (did: string) =>
        did === didExtIssuer
          ? mockResolverExtIssuer
          : { didDocument: null, didDocumentMetadata: {}, didResolutionMetadata: { error: 'internalError' } },
      )
      const digest = computeCredentialDigestJCS(
        mockServiceExtIssuerVc.verifiableCredential[0] as never,
        'sha384',
      )
      fetchMocker.setMockResponses({
        'https://example.com/vp-ser-ext-issued': { ok: true, status: 200, data: mockServiceExtIssuerVc },
        'https://ecs-trust-registry/service-ext-issuer-credential-schema-credential.json': {
          ok: true,
          status: 200,
          data: mockServiceSchemaExtIssuer,
        },
        'https://www.w3.org/ns/credentials/json-schema/v2.json': {
          ok: true,
          status: 200,
          data: mockW3cJsonSchemaV2,
        },
        [`${IDX}/v4/credential-schema/get/12345678`]: {
          ok: true,
          status: 200,
          data: { schema: { id: 12345678, ecosystem_id: 1, digest_algorithm: 'sha384', json_schema: '' } },
        },
        [`${IDX}/v4/di/get/${encodeURIComponent(digest)}`]: {
          ok: true,
          status: 200,
          data: { digest: { digest, created: ANCHORED_AT } },
        },
        [`${IDX}/v4/credential-schema/js/12345678`]: { ok: true, status: 200, data: mockCredentialSchemaSer },
        [`${IDX}/v4/participant/list?did=${encodeURIComponent(didSelfIssued)}&role=ISSUER&schema_id=12345678&when=${encodeURIComponent(ANCHORED_AT)}`]:
          { ok: true, status: 200, data: mockParticipant },
      })

      const result = await resolveDID(didExtIssuer, { verifiablePublicRegistries })

      expect(result.verified).toBe(false)
      expect(result.metadata?.errorCode).toBe(TrustErrorCode.UNAVAILABLE)
    })
  })
})
