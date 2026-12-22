import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'

import { ParticipantRole, resolveCredential, TrustResolutionOutcome, verifyParticipant } from '../../src'
import { clearSchemaCache } from '../../src/utils/helper'
import * as signatureVerifier from '../../src/utils/verifier'
import {
  fetchMocker,
  verifiablePublicRegistries,
  jscCredentialService,
  jsCredentialService,
  ecsService,
  mockParticipant,
  mockW3cJsonSchemaV2,
  mockHolderParticipant,
  mockServiceSchemaSelfIssued,
  ok,
  participantListUrl,
  W3C_META_URL,
} from '../__mocks__'

// the schema documents of the d6a1950112a2 service credential fixture
const serviceSchemaMocks = {
  'https://d6a1950112a2.ngrok-free.app/vt/schemas-example-service-jsc.json': ok(jsCredentialService),
  [W3C_META_URL]: ok(mockW3cJsonSchemaV2),
  'https://d6a1950112a2.ngrok-free.app/vt/cs/v1/js/ecs-service': ok(ecsService),
}

describe('Credential Validator', () => {
  describe('resolver method in mocked environment', () => {
    beforeEach(async () => {
      // Mock verifySignature function since there is no credential signature
      vi.spyOn(signatureVerifier, 'verifySignature').mockResolvedValue({ result: true })

      // Mock global fetch
      fetchMocker.enable()
    })

    afterEach(() => {
      fetchMocker.reset()
      fetchMocker.disable()
      vi.clearAllMocks()
      clearSchemaCache()
    })

    it('should work correctly when the issuer is equal to "did" over testing network.', async () => {
      fetchMocker.setMockResponses({
        ...serviceSchemaMocks,
        'https://d6a1950112a2.ngrok-free.app/v4/participant/list?did=did%3Aweb%3Ad6a1950112a2.ngrok-free.app&role=ISSUER&schema_id=ecs-service&when=2025-11-19T15%3A52%3A45.519Z':
          ok(mockParticipant),
      })

      // Execute method under test
      const result = await resolveCredential(jscCredentialService, {
        verifiablePublicRegistries,
      })
      expect(result.verified).toBe(true)
      expect(result.outcome).toBe(TrustResolutionOutcome.NOT_TRUSTED)
    })

    it('cannot verify a Participant for a schema outside a registry', async () => {
      fetchMocker.setMockResponses({
        ...serviceSchemaMocks,
        'https://d6a1950112a2.ngrok-free.app/v4/participant/list?did=did%3Aweb%3Ad6a1950112a2.ngrok-free.app&role=HOLDER&schema_id=ecs-service&when=2025-11-20T00%3A22%3A56.885Z':
          ok(mockHolderParticipant),
      })

      const result = await verifyParticipant({
        did: 'did:web:d6a1950112a2.ngrok-free.app',
        jsonSchemaCredentialId: 'https://d6a1950112a2.ngrok-free.app/vt/schemas-example-service-jsc.json',
        issuanceDate: '2025-11-20T00:22:56.885Z',
        verifiablePublicRegistries,
        role: ParticipantRole.HOLDER,
      })
      expect(result.verified).toBe(false)
      const requested = (global.fetch as unknown as { mock: { calls: string[][] } }).mock.calls.map(c => c[0])
      expect(requested.some(url => url.includes('/v4/participant/list'))).toBe(false)
    })

    describe('[TR-3] the JSON Schema Credential proof', () => {
      const options = {
        did: 'did:web:issuer.example',
        jsonSchemaCredentialId: 'https://ecs-trust-registry/service-credential-schema-credential.json',
        issuanceDate: '2024-02-08T18:38:46+01:00',
        verifiablePublicRegistries,
        role: ParticipantRole.ISSUER,
      }
      const participantsUrl = participantListUrl(options.did, 'ISSUER', 12345678, options.issuanceDate)
      const requestedParticipants = () =>
        (global.fetch as unknown as { mock: { calls: string[][] } }).mock.calls
          .map(c => c[0])
          .some(url => url.includes('/v4/participant/list'))

      beforeEach(() => {
        fetchMocker.setMockResponses({
          [options.jsonSchemaCredentialId]: ok(mockServiceSchemaSelfIssued),
          [participantsUrl]: ok(mockParticipant),
        })
      })

      it('is verified before the Participant is looked up', async () => {
        const result = await verifyParticipant(options)

        expect(result.verified).toBe(true)
        expect(signatureVerifier.verifySignature).toHaveBeenCalledWith(
          expect.objectContaining({ id: mockServiceSchemaSelfIssued.id }),
          expect.anything(),
          expect.anything(),
        )
        expect(requestedParticipants()).toBe(true)
      })

      it('fails the verification when the proof is not valid, without looking the Participant up', async () => {
        vi.mocked(signatureVerifier.verifySignature).mockResolvedValue({
          result: false,
          error: 'Ed25519 signature verification failed',
        })

        const result = await verifyParticipant(options)

        expect(result.verified).toBe(false)
        expect(requestedParticipants()).toBe(false)
      })

      it('is skipped with skipSchemaCredentialProofCheck', async () => {
        const result = await verifyParticipant({ ...options, skipSchemaCredentialProofCheck: true })

        expect(result.verified).toBe(true)
        expect(signatureVerifier.verifySignature).not.toHaveBeenCalled()
      })
    })
  })
})
