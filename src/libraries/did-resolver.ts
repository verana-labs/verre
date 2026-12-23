import { ed25519 } from '@noble/curves/ed25519.js'
import { DIDResolutionOptions, DIDResolutionResult, DIDResolver, Resolver } from 'did-resolver'
import { resolveDID as resolveWebVh } from 'didwebvh-ts'
import { getResolver as getWebResolver, WebDidFetch } from 'web-did-resolver'

import { TrustErrorCode } from '../types.js'
import { fetchFailureCode } from '../utils/helper.js'

const ed25519Verifier = {
  async verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): Promise<boolean> {
    return ed25519.verify(signature, message, publicKey)
  },
}

// A peer that does not answer gives `internalError`, so `retrieveDidDocument` reports it as UNAVAILABLE.
const webDidResolver: DIDResolver = async (did, parsed, resolver, options): Promise<DIDResolutionResult> => {
  let unavailable = false
  const fetch: WebDidFetch = async (url, init) => {
    try {
      const response = await globalThis.fetch(url, init)
      unavailable = !response.ok && fetchFailureCode(response.status) === TrustErrorCode.UNAVAILABLE
      if (!response.ok) return response
      // Reads the body here, so a connection that drops during the download reaches the catch below.
      const body = await response.text()
      return { status: response.status, statusText: response.statusText, json: async () => JSON.parse(body) }
    } catch (error) {
      unavailable = true
      throw error
    }
  }
  // web-did-resolver 3 types its result with did-resolver 6, whose `@context` is wider than in version 4.
  const result = (await getWebResolver({ fetch }).web(did, parsed, resolver, options)) as DIDResolutionResult
  if (result.didDocument || !unavailable) return result
  return { ...result, didResolutionMetadata: { ...result.didResolutionMetadata, error: 'internalError' } }
}

const webVhDidResolver: DIDResolver = async (did: string): Promise<DIDResolutionResult> => {
  try {
    const result = await resolveWebVh(did, { verifier: ed25519Verifier })
    if (result.meta?.error || !result.doc) {
      const detail = result.meta?.problemDetails?.detail ?? ''
      const status = /HTTP error! status: (\d+)/.exec(detail)?.[1]
      const unavailable = status
        ? fetchFailureCode(Number(status)) === TrustErrorCode.UNAVAILABLE
        : /fetch failed|terminated/.test(detail)
      return {
        didResolutionMetadata: { error: unavailable ? 'internalError' : 'notFound', message: detail },
        didDocument: null,
        didDocumentMetadata: result.meta ?? {},
      }
    }

    return {
      didResolutionMetadata: {},
      didDocument: result.doc,
      didDocumentMetadata: result.meta ?? {},
    }
  } catch (e: unknown) {
    const message = e instanceof Error ? e.message : String(e)
    return {
      didResolutionMetadata: { error: 'internalError', message },
      didDocument: null,
      didDocumentMetadata: {},
    }
  }
}

export const baseResolver = new Resolver({
  web: webDidResolver,
  webvh: webVhDidResolver,
})

export const resolverInstance = createCachedResolver(baseResolver)

export type CachedResolver = Resolver & { clear: () => void }
export function createCachedResolver(innerResolver: Resolver, ttlMs: number = 5 * 60 * 1000): CachedResolver {
  const cache = new Map<string, { promise: Promise<DIDResolutionResult>; expiresAt: number }>()

  const cachedResolver = {
    ...innerResolver,
    resolve: async (didUrl: string, options?: DIDResolutionOptions): Promise<DIDResolutionResult> => {
      const baseDid = didUrl.split(/[#?]/)[0]
      const entry = cache.get(baseDid)

      if (!entry || Date.now() > entry.expiresAt) {
        const args: [string, DIDResolutionOptions?] = options ? [baseDid, options] : [baseDid]
        const promise = innerResolver.resolve(...args).catch(err => {
          cache.delete(baseDid)
          throw err
        })

        cache.set(baseDid, { promise, expiresAt: Date.now() + ttlMs })
      }

      return cache.get(baseDid)!.promise
    },
    clear: () => {
      cache.clear()
    },
  }
  return cachedResolver as any as CachedResolver
}
