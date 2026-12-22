import { ed25519 } from '@noble/curves/ed25519.js'
import { concatBytes } from '@noble/hashes/utils'
import { base58 } from '@scure/base'

import { jcsProof } from './signatureVerification'

// A test Ecosystem that issues JSON Schema Credentials with a real eddsa-jcs-2022 proof, for the
// resolutions that verify signatures for real ([TR-3]). The key is fixed so fixtures are stable.
export const ecosystemDid = 'did:web:ecosystem.example'
export const ecosystemVerificationMethodId = `${ecosystemDid}#key-1`
const ecosystemSecretKey = new Uint8Array(32).fill(0x42)

export const ecosystemDidDocument = {
  '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/multikey/v1'],
  id: ecosystemDid,
  verificationMethod: [
    {
      id: ecosystemVerificationMethodId,
      type: 'Multikey',
      controller: ecosystemDid,
      publicKeyMultibase: `z${base58.encode(
        concatBytes(new Uint8Array([0xed, 0x01]), ed25519.getPublicKey(ecosystemSecretKey)),
      )}`,
    },
  ],
  assertionMethod: [ecosystemVerificationMethodId],
  authentication: [ecosystemVerificationMethodId],
}

export const ecosystemResolver = {
  didResolutionMetadata: {},
  didDocumentMetadata: {},
  didDocument: ecosystemDidDocument,
}

/**
 * Re-issues a schema credential fixture as the test Ecosystem: same content, `issuer` set to the
 * Ecosystem DID and a valid `eddsa-jcs-2022` DataIntegrityProof in place of the placeholder proof.
 */
export const signSchemaCredential = <T extends Record<string, unknown>>(credential: T): T => {
  const { proof: _placeholder, ...rest } = credential
  const unsecured = { ...rest, issuer: ecosystemDid }
  const proof = jcsProof(
    unsecured,
    {
      type: 'DataIntegrityProof',
      cryptosuite: 'eddsa-jcs-2022',
      created: '2024-01-01T00:00:00Z',
      verificationMethod: ecosystemVerificationMethodId,
      proofPurpose: 'assertionMethod',
    },
    { sign: data => ed25519.sign(data, ecosystemSecretKey), multibase: 'z' },
  )
  return { ...unsecured, proof } as unknown as T
}
