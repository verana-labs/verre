import { sha256, sha384 } from '@noble/hashes/sha2'
import { concatBytes } from '@noble/hashes/utils'
import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { base58, base64urlnopad } from '@scure/base'
import _canonicalize from 'canonicalize'
import { Resolver } from 'did-resolver'
import { describe, expect, it } from 'vitest'

import { IVerreLogger } from '../../src/types'
import { verifySignature } from '../../src/utils/verifier'
// W3C Quantum-Resistant Cryptosuites test vector, unmodified:
// https://github.com/w3c/vc-di-quantum-resistant/blob/main/testVectors/mldsa65-jcs-2024/signed-mldsa65-jcs-2024.json
import w3cSignedCredential from '../__mocks__/signed-mldsa65-jcs-2024.json'

const canonicalize = ((_canonicalize as any).default ?? _canonicalize) as (input: unknown) => string

type Document = Parameters<typeof verifySignature>[0]
const silentLogger: IVerreLogger = { debug() {}, info() {}, warn() {}, error() {} }

/** A resolver of a single DID whose verification methods are all authorized for both proof purposes */
const resolverOf = (did: string, verificationMethod: { id: string; [key: string]: unknown }[]) =>
  ({
    resolve: async () => ({
      didResolutionMetadata: {},
      didDocumentMetadata: {},
      didDocument: {
        id: did,
        verificationMethod: verificationMethod.map(vm => ({ controller: did, ...vm })),
        assertionMethod: verificationMethod.map(vm => vm.id),
        authentication: verificationMethod.map(vm => vm.id),
      },
    }),
  }) as unknown as Resolver
const verify = (document: unknown, resolver: Resolver) =>
  verifySignature(document as Document, resolver, silentLogger)

// Deterministic keys, from 32-byte seeds
const mldsa65Keys = ml_dsa65.keygen(new Uint8Array(32).fill(7))
const mldsa44Keys = ml_dsa44.keygen(new Uint8Array(32).fill(7))

// Multikey headers: unsigned varints of 0x1211 and 0x1210
const mldsa65MultikeyBytes = concatBytes(new Uint8Array([0x91, 0x24]), mldsa65Keys.publicKey)
const mldsa65Multikey = `u${base64urlnopad.encode(mldsa65MultikeyBytes)}`
const mldsa44Multikey = `u${base64urlnopad.encode(
  concatBytes(new Uint8Array([0x90, 0x24]), mldsa44Keys.publicKey),
)}`

const did = 'did:web:pq.example'
const mldsa65VmId = `${did}#mldsa65-key`
const mldsa44VmId = `${did}#mldsa44-key`
const resolver = resolverOf(did, [
  { id: mldsa44VmId, type: 'Multikey', publicKeyMultibase: mldsa44Multikey },
  { id: mldsa65VmId, type: 'Multikey', publicKeyMultibase: mldsa65Multikey },
])

const unsecuredCredential = {
  '@context': ['https://www.w3.org/ns/credentials/v2'],
  id: 'https://pq.example/credentials/service',
  type: ['VerifiableCredential'],
  issuer: did,
  validFrom: '2026-12-01T00:00:00Z',
  credentialSubject: { id: did, name: 'PQ service' },
}

const proofOptions = {
  type: 'DataIntegrityProof',
  cryptosuite: 'mldsa65-jcs-2024',
  verificationMethod: mldsa65VmId,
  proofPurpose: 'assertionMethod',
}

const secure = (
  unsecured: Record<string, unknown>,
  {
    options = proofOptions,
    hash = sha384,
    sign = data => ml_dsa65.sign(data, mldsa65Keys.secretKey),
  }: {
    options?: Record<string, unknown>
    hash?: (data: string) => Uint8Array
    sign?: (data: Uint8Array) => Uint8Array
  } = {},
) => {
  const proofConfig = { ...options, '@context': unsecured['@context'] }
  const signature = sign(concatBytes(hash(canonicalize(proofConfig)), hash(canonicalize(unsecured))))
  return { ...unsecured, proof: { ...proofConfig, proofValue: `u${base64urlnopad.encode(signature)}` } }
}

describe('DataIntegrityProof (mldsa65-jcs-2024) verification', () => {
  describe('W3C test vector', () => {
    // the vector uses the bare did:key as its verificationMethod
    const vectorDid = w3cSignedCredential.proof.verificationMethod
    const vectorResolver = resolverOf(vectorDid, [
      { id: vectorDid, type: 'Multikey', publicKeyMultibase: vectorDid.slice('did:key:'.length) },
    ])

    it('verifies the signed credential', async () => {
      const { result, error } = await verify(w3cSignedCredential, vectorResolver)
      expect(error).toBeUndefined()
      expect(result).toBe(true)
    })

    it('rejects the signed credential once altered', async () => {
      const { result, error } = await verify({ ...w3cSignedCredential, name: 'Altered' }, vectorResolver)
      expect(result).toBe(false)
      expect(error).toBe('ML-DSA-65 signature verification failed')
    })
  })

  it('verifies a presentation and the credential it carries', async () => {
    const vp = secure(
      {
        '@context': ['https://www.w3.org/ns/credentials/v2'],
        type: ['VerifiablePresentation'],
        holder: did,
        verifiableCredential: [secure(unsecuredCredential)],
      },
      { options: { ...proofOptions, proofPurpose: 'authentication' } },
    )
    const { result, error } = await verify(vp, resolver)
    expect(error).toBeUndefined()
    expect(result).toBe(true)
  })

  it('rejects a signature over SHA-256 hashes, the ones mldsa44-jcs-2024 uses', async () => {
    const { result, error } = await verify(secure(unsecuredCredential, { hash: sha256 }), resolver)
    expect(result).toBe(false)
    expect(error).toBe('ML-DSA-65 signature verification failed')
  })

  it('requires a 3309-byte signature', async () => {
    const vc = secure(unsecuredCredential, { sign: data => ml_dsa44.sign(data, mldsa44Keys.secretKey) })
    const { result, error } = await verify(vc, resolver)
    expect(result).toBe(false)
    expect(error).toBe('Invalid ML-DSA-65 signature length: 2420')
  })

  it('rejects a verification method that holds a key of the other parameter set', async () => {
    const mldsa65With44Key = secure(unsecuredCredential, {
      options: { ...proofOptions, verificationMethod: mldsa44VmId },
    })
    expect(await verify(mldsa65With44Key, resolver)).toMatchObject({
      result: false,
      error: `Verification method ${mldsa44VmId} holds a ML-DSA-44 key, but the proof requires ML-DSA-65`,
    })

    const mldsa44With65Key = secure(unsecuredCredential, {
      options: { ...proofOptions, cryptosuite: 'mldsa44-jcs-2024' },
      hash: sha256,
      sign: data => ml_dsa44.sign(data, mldsa44Keys.secretKey),
    })
    expect(await verify(mldsa44With65Key, resolver)).toMatchObject({
      result: false,
      error: `Verification method ${mldsa65VmId} holds a ML-DSA-65 key, but the proof requires ML-DSA-44`,
    })
  })

  it.each([
    ['a base58-btc Multikey', { publicKeyMultibase: `z${base58.encode(mldsa65MultikeyBytes)}` }],
    [
      'an AKP JSON Web Key (RFC 9964)',
      {
        publicKeyJwk: { kty: 'AKP', alg: 'ML-DSA-65', pub: base64urlnopad.encode(mldsa65Keys.publicKey) },
      },
    ],
  ])('accepts the key as %s', async (_encoding, key) => {
    const { result, error } = await verify(
      secure(unsecuredCredential),
      resolverOf(did, [{ id: mldsa65VmId, type: 'Multikey', ...key }]),
    )
    expect(error).toBeUndefined()
    expect(result).toBe(true)
  })

  it('rejects an AKP key that is not 1952 bytes long', async () => {
    const { result, error } = await verify(
      secure(unsecuredCredential),
      resolverOf(did, [
        {
          id: mldsa65VmId,
          type: 'JsonWebKey',
          // ML-DSA-65 named, ML-DSA-44 sized
          publicKeyJwk: { kty: 'AKP', alg: 'ML-DSA-65', pub: base64urlnopad.encode(mldsa44Keys.publicKey) },
        },
      ]),
    )
    expect(result).toBe(false)
    expect(error).toBe(`No supported ML-DSA-65 public key in verification method: ${mldsa65VmId}`)
  })
})
