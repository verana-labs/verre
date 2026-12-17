import _canonicalize from 'canonicalize'
import { Resolver } from 'did-resolver'

import { IVerreLogger } from '../../src/types'
import { verifySignature } from '../../src/utils/verifier'

// Node16 CJS interop: default import may be the namespace or the value itself
export const canonicalize = ((_canonicalize as any).default ?? _canonicalize) as (input: unknown) => string

export const silentLogger: IVerreLogger = { debug() {}, info() {}, warn() {}, error() {} }

/** A resolver of the given DID documents, keyed by DID; any other DID is not found. */
export const resolverFor = (documents: Record<string, unknown>) =>
  ({
    resolve: async (did: string) =>
      documents[did]
        ? { didResolutionMetadata: {}, didDocumentMetadata: {}, didDocument: documents[did] }
        : { didResolutionMetadata: { error: 'notFound' }, didDocumentMetadata: {}, didDocument: null },
  }) as unknown as Resolver

/** Verifies the proofs of a credential or presentation fixture, whatever its static type. */
export const verify = (document: unknown, resolver: Resolver) =>
  verifySignature(document as Parameters<typeof verifySignature>[0], resolver, silentLogger)
