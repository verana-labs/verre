import { sha256 } from '@noble/hashes/sha2'
import { concatBytes } from '@noble/hashes/utils'
import { base58, base64urlnopad } from '@scure/base'
import _canonicalize from 'canonicalize'
import { Resolver } from 'did-resolver'

import { IVerreLogger } from '../../src/types'
import { verifySignature } from '../../src/utils/verifier'

// Node16 CJS interop: default import may be the namespace or the value itself
export const canonicalize = ((_canonicalize as any).default ?? _canonicalize) as (input: unknown) => string

export const silentLogger: IVerreLogger = { debug() {}, info() {}, warn() {}, error() {} }

export const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value))

/** A resolver of the given DID documents, keyed by DID; any other DID is not found. */
export const resolverFor = (documents: Record<string, unknown>) =>
  ({
    resolve: async (did: string) =>
      documents[did]
        ? { didResolutionMetadata: {}, didDocumentMetadata: {}, didDocument: documents[did] }
        : { didResolutionMetadata: { error: 'notFound' }, didDocumentMetadata: {}, didDocument: null },
  }) as unknown as Resolver

/** A resolver of a single DID whose verification methods are all authorized for both proof purposes */
export const resolverOf = (did: string, verificationMethod: { id: string; [key: string]: unknown }[]) =>
  resolverFor({
    [did]: {
      id: did,
      verificationMethod: verificationMethod.map(vm => ({ controller: did, ...vm })),
      assertionMethod: verificationMethod.map(vm => vm.id),
      authentication: verificationMethod.map(vm => vm.id),
    },
  })

/** Verifies the proofs of a credential or presentation fixture, whatever its static type. */
export const verify = (document: unknown, resolver: Resolver) =>
  verifySignature(document as Parameters<typeof verifySignature>[0], resolver, silentLogger)

/**
 * A Data Integrity proof of a JCS cryptosuite (eddsa-jcs-2022, mldsa*-jcs-2024): the signature of
 * hash(proof config) || hash(document), with the proof config taking the document @context.
 */
export const jcsProof = (
  unsecured: Record<string, unknown>,
  options: Record<string, unknown>,
  {
    hash = sha256,
    sign,
    multibase,
  }: {
    hash?: (data: string) => Uint8Array
    sign: (data: Uint8Array) => Uint8Array
    multibase: 'z' | 'u'
  },
) => {
  const proofConfig = { ...options, '@context': unsecured['@context'] }
  const signature = sign(concatBytes(hash(canonicalize(proofConfig)), hash(canonicalize(unsecured))))
  const encoded = multibase === 'z' ? base58.encode(signature) : base64urlnopad.encode(signature)
  return { ...proofConfig, proofValue: `${multibase}${encoded}` }
}
