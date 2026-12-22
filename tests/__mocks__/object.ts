// __mocks__/didMocks.ts

import { ECS, IRegistryAdapter, VerifiablePublicRegistry } from '../../src'
import { computeCredentialDigestJCS } from '../../src/utils/credentialDigest'

import { essentialSchemas } from './data'
import { MockResponse, ok } from './fetch'

export const IDX = 'https://idx.testnet.verana.network'
// [IDX-VT-EVAL-1] the instant the ledger anchored the fixture credentials, as the participant fixtures encode it
export const ANCHORED_AT = '2024-02-08T18:38:46+01:00'
export const W3C_META_URL = 'https://www.w3.org/ns/credentials/json-schema/v2.json'
// the digestSRI of the bundled W3C meta-schema, as the Verifiable Trust JSON Schema Credentials pin it
export const W3C_META_DIGEST = 'sha384-FdPKzKLFNWo+3ZqV9vjuY8aNQk+636lvGRKKNzAfy93Q9jf+lNHD8j91g/KHWCBX'

// computed once, so that every fixture credential expires at the same instant
const EXPIRES_AT = new Date(new Date().setFullYear(new Date().getFullYear() + 5)).toISOString()

export const participantListUrl = (did: string, role: string, schemaId: number, when = ANCHORED_AT) =>
  `${IDX}/v4/participant/list?did=${encodeURIComponent(did)}&role=${role}&schema_id=${schemaId}&when=${encodeURIComponent(when)}`

/** The indexer responses that anchor the given credentials under the given credential schemas. */
export const anchorMocks = (schemaIds: number[], vcs: unknown[]) => {
  const mocks: Record<string, MockResponse> = {}
  for (const id of schemaIds) {
    mocks[`${IDX}/v4/credential-schema/get/${id}`] = ok({
      schema: { id, ecosystem_id: 1, digest_algorithm: 'sha384', json_schema: '' },
    })
  }
  for (const vc of vcs) {
    const digest = computeCredentialDigestJCS(vc as never, 'sha384')
    mocks[`${IDX}/v4/di/get/${encodeURIComponent(digest)}`] = ok({ digest: { digest, created: ANCHORED_AT } })
  }
  return mocks
}

export const didExtIssuer = 'did:web:issuer.trusted.example.com'
export const didSelfIssued = 'did:web:service.self-issued.example.com'
export const credentialDid = 'did:web:d6a1950112a2.ngrok-free.app'

export const mockDidDocumentSelfIssued = {
  didDocument: {
    id: didSelfIssued,
    service: [
      {
        id: `${didSelfIssued}#vpr-schemas-service-c-vp`,
        type: 'LinkedVerifiablePresentation',
        serviceEndpoint: ['https://example.com/vp-ser-self-issued'],
      },
      {
        id: `${didSelfIssued}#vpr-schemas-org-c-vp`,
        type: 'LinkedVerifiablePresentation',
        serviceEndpoint: ['https://example.com/vp-org'],
      },
    ],
  },
}

export const mockDidDocumentSelfIssuedExtIssuer = {
  didDocument: {
    id: didExtIssuer,
    service: [
      {
        id: `${didExtIssuer}#vpr-schemas-c-vp`,
        type: 'LinkedVerifiablePresentation',
        serviceEndpoint: ['https://example.com/vp-ser-ext-issued'],
      },
      {
        id: `${didExtIssuer}#vpr-schemas-trust-registry`,
        type: 'VerifiablePublicRegistry',
        serviceEndpoint: ['https://example.com/trust-registry'],
      },
    ],
  },
}

export const mockResolverSelfIssued = {
  didResolutionMetadata: {},
  didDocumentMetadata: {},
  ...mockDidDocumentSelfIssued,
}

export const mockResolverExtIssuer = {
  didResolutionMetadata: {},
  didDocumentMetadata: {},
  ...mockDidDocumentSelfIssuedExtIssuer,
}

export const createVerifiableCredential = (
  issuer: string,
  credentialSchema: Record<string, any>,
  credentialSubject: Record<string, any>,
) => ({
  '@context': [
    'https://www.w3.org/2018/credentials/v1',
    {
      schema: 'https://schema.org/',
    },
  ],
  id: 'https://example.tr/credentials/OrganizationJsonSchemaCredential',
  issuer,
  issuanceDate: '2024-02-08T18:38:46+01:00',
  expirationDate: EXPIRES_AT,
  type: ['VerifiableCredential', 'JsonSchemaCredential'],
  credentialSubject: {
    ...credentialSubject,
  },
  credentialSchema: {
    ...credentialSchema,
  },
  proof: {
    type: 'Ed25519Signature2018',
    created: '2024-02-08T17:38:46Z',
    verificationMethod: `${issuer}#key-1`,
    proofPurpose: 'assertionMethod',
    jws: 'eyJhbGciOiJFZERTQSIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19..signature',
  },
})

export const createVerifiablePresentation = (
  holder: string,
  issuer: string,
  credentialSchema: Record<string, any>,
  credentialSubject: Record<string, any>,
) => {
  const verifiableCredential = createVerifiableCredential(issuer, credentialSchema, credentialSubject)

  return {
    '@context': ['https://www.w3.org/2018/credentials/v1'],
    holder,
    type: ['VerifiablePresentation'],
    verifiableCredential: [verifiableCredential],
    id: `https://example.com/verifiable-presentation-${holder}.jsonld`,
    proof: {
      type: 'Ed25519Signature2018',
      created: '2024-02-08T17:38:46Z',
      verificationMethod: `${issuer}#key-1`,
      proofPurpose: 'assertionMethod',
      jws: 'eyJhbGciOiJFZERTQSIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19..signature',
    },
  }
}

export const mockW3cJsonSchemaV2 = {
  $schema: 'https://json-schema.org/draft/2020-12/schema',
  $id: 'https://www.w3.org/2022/credentials/v2/json-schema-credential-schema.json',
  description:
    'JSON Schema for a Verifiable Credential of type JsonSchemaCredential according to the Verifiable Credentials Data Model v2',
  type: 'object',
  properties: {
    type: {
      type: 'array',
      const: ['VerifiableCredential', 'JsonSchemaCredential'],
    },
    credentialSubject: {
      type: 'object',
      properties: {
        type: {
          type: 'string',
          const: 'JsonSchema',
        },
        jsonSchema: {
          $ref: 'https://json-schema.org/draft/2020-12/schema',
        },
      },
      required: ['type', 'jsonSchema'],
    },
    credentialSchema: {
      type: 'object',
      properties: {
        id: {
          type: 'string',
          const: 'https://www.w3.org/ns/credentials/json-schema/v2.json',
        },
        type: {
          type: 'string',
          const: 'JsonSchema',
        },
        digestSRI: {
          type: 'string',
        },
      },
      required: ['id', 'type', 'digestSRI'],
    },
  },
  required: ['type', 'credentialSubject', 'credentialSchema'],
}

export const mockServiceVcSelfIssued = createVerifiablePresentation(
  'did:example:123',
  didSelfIssued,
  {
    id: 'https://ecs-trust-registry/service-credential-schema-credential.json',
    type: 'JsonSchemaCredential',
  },
  {
    id: 'did:example:self-issued',
    name: 'Example LLC',
    type: 'ServiceCredential',
    description: 'Example service credential',
    logoUri: 'https://example.com/logo.png',
    logoDigestSri: 'sha384-AAAA',
    minimumAgeRequired: 18,
    termsAndConditionsUri: 'https://example.com/terms',
    termsAndConditionsDigestSri: 'sha384-BBBB',
    privacyPolicyUri: 'https://example.com/privacy',
    privacyPolicyDigestSri: 'sha384-CCCC',
  },
)

export const mockServiceExtIssuerVc = createVerifiablePresentation(
  'did:example:123',
  didSelfIssued,
  {
    id: 'https://ecs-trust-registry/service-ext-issuer-credential-schema-credential.json',
    type: 'JsonSchemaCredential',
  },
  {
    id: 'did:example:ext-issuer',
    name: 'Example LLC',
    type: 'ServiceCredential',
    description: 'Example service credential',
    logoUri: 'https://example.com/logo.png',
    logoDigestSri: 'sha384-AAAA',
    minimumAgeRequired: 18,
    termsAndConditionsUri: 'https://example.com/terms',
    termsAndConditionsDigestSri: 'sha384-BBBB',
    privacyPolicyUri: 'https://example.com/privacy',
    privacyPolicyDigestSri: 'sha384-CCCC',
  },
)

export const mockServiceSchemaSelfIssued = createVerifiableCredential(
  didSelfIssued,
  {
    id: 'https://www.w3.org/ns/credentials/json-schema/v2.json',
    type: 'JsonSchema',
    digestSRI: 'sha256-qm/TCo3y3vnDW3lvcF42wTannkJbyU+uUxWHyl23NKM=',
  },
  {
    id: 'vpr:verana:vna-testnet-1:cs:12345678',
    type: 'JsonSchema',
    jsonSchema: {
      $ref: 'vpr:verana:vna-testnet-1:cs:12345678',
    },
    digestSRI: 'sha256-kS6EOTrjYcU1r3Kzv5Ad3w1rj/Hzoc0kAw45ztM5SaY=',
  },
)

export const mockServiceSchemaExtIssuer = createVerifiableCredential(
  didSelfIssued,
  {
    id: 'https://www.w3.org/ns/credentials/json-schema/v2.json',
    type: 'JsonSchema',
    digestSRI: 'sha256-qm/TCo3y3vnDW3lvcF42wTannkJbyU+uUxWHyl23NKM=',
  },
  {
    id: 'vpr:verana:vna-testnet-1:cs:12345678',
    type: 'JsonSchema',
    jsonSchema: {
      $ref: 'vpr:verana:vna-testnet-1:cs:12345678',
    },
    digestSRI: 'sha256-kS6EOTrjYcU1r3Kzv5Ad3w1rj/Hzoc0kAw45ztM5SaY=',
  },
)

export const mockOrgVc = createVerifiablePresentation(
  didSelfIssued,
  didSelfIssued,
  {
    id: 'https://ecs-trust-registry/org-credential-schema-credential.json',
    type: 'JsonSchemaCredential',
  },
  {
    id: 'did:example:456',
    name: 'Example Corp',
    logoUri: 'https://example.com/logo.png',
    logoDigestSri: 'sha384-DDDD',
    registryId: 'EX-123456',
    registryUri: 'https://registry.example.com/org/EX-123456',
    address: '123 Example Street, Example City, EX 10001',
    countryCode: 'US',
  },
)

export const mockOrgSchema = createVerifiableCredential(
  didSelfIssued,
  {
    id: 'https://www.w3.org/ns/credentials/json-schema/v2.json',
    type: 'JsonSchema',
    digestSRI: 'sha256-qm/TCo3y3vnDW3lvcF42wTannkJbyU+uUxWHyl23NKM=',
  },
  {
    id: 'vpr:verana:vna-testnet-1:cs:12345671',
    type: 'JsonSchema',
    jsonSchema: {
      $ref: 'vpr:verana:vna-testnet-1:cs:12345671',
    },
    digestSRI: 'sha256-vwLut/MpniwiUbd/YcELS44c7SauVeHFHMFN7M9LNaY=',
  },
)

export const mockOrgVcWithoutIssuer = createVerifiablePresentation(
  'did:example:123',
  didSelfIssued,
  {
    id: 'https://ecs-trust-registry/org-credential-schema-credential.json',
    type: 'JsonSchemaCredential',
  },
  {
    id: 'did:example:456',
    name: 'Example Corp',
    logoUri: 'https://example.com/logo.png',
    logoDigestSri: 'sha384-DDDD',
    registryId: 'EX-123456',
    registryUri: 'https://registry.example.com/org/EX-123456',
    address: '123 Example Street, Example City, EX 10001',
    countryCode: 'US',
  },
)

export const mockOrgSchemaWithoutIssuer = createVerifiableCredential(
  didSelfIssued,
  {
    id: 'https://www.w3.org/ns/credentials/json-schema/v2.json',
    type: 'JsonSchema',
    digestSRI: 'sha256-qm/TCo3y3vnDW3lvcF42wTannkJbyU+uUxWHyl23NKM=',
  },
  {
    id: 'vpr:verana:vna-testnet-1:cs:12345673',
    type: 'JsonSchema',
    jsonSchema: {
      $ref: 'vpr:verana:vna-testnet-1:cs:12345673',
    },
    digestSRI: 'sha256-vwLut/MpniwiUbd/YcELS44c7SauVeHFHMFN7M9LNaY=',
  },
)

export const mockParticipant = {
  participants: [
    {
      role: 'ISSUER',
      created: '2000-11-18T15:26:01.487Z',
      participant_state: 'ACTIVE',
    },
  ],
}

export const mockHolderParticipant = {
  participants: [
    {
      role: 'HOLDER',
      created: '2000-11-18T15:26:01.487Z',
      participant_state: 'ACTIVE',
    },
  ],
}

export const mockCredentialSchemaOrg = essentialSchemas[ECS.ORG]

export const mockCredentialSchemaSer = essentialSchemas[ECS.SERVICE]

export const verifiablePublicRegistries: VerifiablePublicRegistry[] = [
  {
    id: 'vna-testnet-1',
    scheme: 'vpr:verana:vna-testnet-1',
    api: ['https://idx.testnet.verana.network'],
    production: true,
  },
  {
    id: 'vna-devnet-1',
    scheme: 'vpr:verana:vna-devnet-1',
    api: ['https://idx.devnet.verana.network'],
    production: false,
  },
]

export function createRegistriesWithAdapter(adapter: IRegistryAdapter): VerifiablePublicRegistry[] {
  return [
    {
      id: 'vna-testnet-1',
      scheme: 'vpr:verana:vna-testnet-1',
      api: ['https://idx.testnet.verana.network'],
      production: true,
      adapter,
    },
  ]
}

// Mock integration didDocument
export const integrationDidDoc = JSON.parse(
  '{"@context": ["https://w3id.org/did/v1","https://w3id.org/security/suites/ed25519-2018/v1","https://w3id.org/security/suites/x25519-2019/v1","https://identity.foundation/linked-vp/contexts/v1"],"id": "did:web:bcccdd780017.ngrok-free.app","verificationMethod": [{"controller": "did:web:bcccdd780017.ngrok-free.app","id": "did:web:bcccdd780017.ngrok-free.app#z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX","publicKeyBase58": "AKnL4NNf3DGWZJS6cPknBuEGnVsV4A4m5tgebLHaRSZ9","type": "Ed25519VerificationKey2018"},{"controller": "did:web:bcccdd780017.ngrok-free.app","id": "did:web:bcccdd780017.ngrok-free.app#key-agreement-1","publicKeyBase58": "84vmKe5yQdhGtGRhwFxL4vM3fFakp3x3AfLAUzaLBwCz","type": "X25519KeyAgreementKey2019"}],"service": [{"id": "did:web:bcccdd780017.ngrok-free.app#did-communication","serviceEndpoint": "wss://bcccdd780017.ngrok-free.app","type": "did-communication","priority": 0,"recipientKeys": ["did:web:bcccdd780017.ngrok-free.app#key-agreement-1"],"routingKeys": [],"accept": ["didcomm/aip2;env=rfc19"]},{"id": "did:web:bcccdd780017.ngrok-free.app#vpr-schemas-service-c-vp","serviceEndpoint": "https://bcccdd780017.ngrok-free.app/self-tr/ecs-service-c-vp.json","type": "LinkedVerifiablePresentation"},{"id": "did:web:bcccdd780017.ngrok-free.app#vpr-schemas-org-c-vp","serviceEndpoint": "https://bcccdd780017.ngrok-free.app/self-tr/ecs-org-c-vp.json","type": "LinkedVerifiablePresentation"},{"id": "did:web:bcccdd780017.ngrok-free.app#anoncreds","serviceEndpoint": "https://bcccdd780017.ngrok-free.app/anoncreds/v1","type": "AnonCredsRegistry"}],"authentication": ["did:web:bcccdd780017.ngrok-free.app#z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX"],"assertionMethod": ["did:web:bcccdd780017.ngrok-free.app#z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX"],"keyAgreement": ["did:web:bcccdd780017.ngrok-free.app#key-agreement-1"]}',
)
export const linkedVpService = JSON.parse(
  '{"id":"did:web:bcccdd780017.ngrok-free.app","context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiablePresentation"],"verifiableCredential":[{"@context":["https://www.w3.org/2018/credentials/v1","https://www.w3.org/2018/credentials/examples/v1"],"id":"did:web:bcccdd780017.ngrok-free.app","type":["VerifiableCredential","VerifiableTrustCredential"],"issuer":"did:web:bcccdd780017.ngrok-free.app","issuanceDate":"2025-09-03T13:50:32.354Z","expirationDate":"2035-09-01T13:50:32.354Z","credentialSubject":{"name":"Test VS Agent","type":"WEB_PORTAL","description":"Some description","logo":"data:image/png;base64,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","minimumAgeRequired":18,"termsAndConditions":"https://example.com/terms","privacyPolicy":"https://example.com/privacy","id":"did:web:bcccdd780017.ngrok-free.app"},"credentialSchema":{"id":"https://bcccdd780017.ngrok-free.app/self-tr/schemas-example-service.json","type":"JsonSchemaCredential"},"proof":{"verificationMethod":"did:web:bcccdd780017.ngrok-free.app#z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX","type":"Ed25519Signature2018","created":"2025-09-03T13:50:32Z","proofPurpose":"assertionMethod","jws":"eyJhbGciOiJFZERTQSIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19..UNxxjVJKBfbRJwE_xpKdCCjtq3VGw4tveqc3QF7Lcww9eTZD7qVew3Ysg86Tyl2rc7vp5r5x3gMoWSi-_pghDA=="}}],"holder":"did:web:bcccdd780017.ngrok-free.app","proof":{"verificationMethod":"did:web:bcccdd780017.ngrok-free.app#z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX","type":"Ed25519Signature2018","created":"2025-09-03T13:50:32Z","proofPurpose":"assertionMethod","jws":"eyJhbGciOiJFZERTQSIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19..2mi0b-WGlW3ZAMk7ohZ1wtwpdWNNTT_U9G2gq54V6gKFnK2V2nUMNmIVDFjaAQBvfB7xQcus8gDERkBeRXOrCg=="}}',
)
export const linkedVpServiceWithInvalidJws = {
  ...linkedVpService,
  verifiableCredential: [
    {
      ...linkedVpService.verifiableCredential[0],
      proof: {
        ...linkedVpService.verifiableCredential[0].proof,
        jws: 'invalid-jws-signature',
      },
    },
  ],
}
export const linkedVpOrg = JSON.parse(
  '{"id":"did:web:bcccdd780017.ngrok-free.app","context":["https://www.w3.org/2018/credentials/v1"],"type":["VerifiablePresentation"],"verifiableCredential":[{"@context":["https://www.w3.org/2018/credentials/v1","https://www.w3.org/2018/credentials/examples/v1"],"id":"did:web:bcccdd780017.ngrok-free.app","type":["VerifiableCredential","VerifiableTrustCredential"],"issuer":"did:web:bcccdd780017.ngrok-free.app","issuanceDate":"2025-09-03T13:50:33.394Z","expirationDate":"2035-09-01T13:50:33.394Z","credentialSubject":{"name":"Test VS Agent","logo":"data:image/png;base64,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","registryId":"ID-123","registryUri":"https://example.com/registry","address":"Some address","countryCode":"CO","id":"did:web:bcccdd780017.ngrok-free.app"},"credentialSchema":{"id":"https://bcccdd780017.ngrok-free.app/self-tr/schemas-example-org.json","type":"JsonSchemaCredential"},"proof":{"verificationMethod":"did:web:bcccdd780017.ngrok-free.app#z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX","type":"Ed25519Signature2018","created":"2025-09-03T13:50:33Z","proofPurpose":"assertionMethod","jws":"eyJhbGciOiJFZERTQSIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19..VHGQDi2Ljr-Q73zyOs2IVBbWA_sRk8KdhCzjpMHCe4vd8KFcggMy-O2MM5Kc_hqMqAjaMSZXHnFtjgrfylEVAg=="}}],"holder":"did:web:bcccdd780017.ngrok-free.app","proof":{"verificationMethod":"did:web:bcccdd780017.ngrok-free.app#z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX","type":"Ed25519Signature2018","created":"2025-09-03T13:50:33Z","proofPurpose":"assertionMethod","jws":"eyJhbGciOiJFZERTQSIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19..RchhpUoyFTe2J85gaZoWkkddtq9Ka9G9s6moxtKIJf5vtYEXhI-t9DStyJpEjwUxkgnYOFcHOhk-mKsD4ZD1Aw=="}}',
)
export const jsonSchemaCredentialService = JSON.parse(
  '{"@context":["https://www.w3.org/2018/credentials/v1","https://www.w3.org/2018/credentials/examples/v1"],"id":"did:web:bcccdd780017.ngrok-free.app","type":["VerifiableCredential","JsonSchemaCredential"],"issuer":"did:web:bcccdd780017.ngrok-free.app","issuanceDate":"2025-07-25T16:08:15.411Z","expirationDate":"2026-07-25T16:08:15.411Z","credentialSubject":{"type":"JsonSchema","jsonSchema":{"$ref":"https://idx.testnet.verana.network/verana/cs/v1/js/132"},"digestSRI":"sha256-Tc/FI2z4l4c6RFKJ0kBsGDytHCAFX21P7ute5K7mve0=","id":"https://idx.testnet.verana.network/verana/cs/v1/js/132"},"credentialSchema":{"id":"https://www.w3.org/ns/credentials/json-schema/v2.json","type":"JsonSchema","digestSRI":"sha256-uhDF+eHn125oXYJUw46bbw/YJZxeyMPowWbJlTVPxnk="},"proof":{"verificationMethod":"did:web:bcccdd780017.ngrok-free.app#z6Mki3RxG2xc2zBeipUV8rkbbTKXJ4XCGLKPNn93atRdMzpV","type":"Ed25519Signature2018","created":"2025-07-25T16:08:16Z","proofPurpose":"assertionMethod","jws":"eyJhbGciOiJFZERTQSIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19..pgFkhFzCmrvN38OjDcZqqieeYr1GOB7rQisE4arkxpoCl9DTwDSZiFHIl1cb14jdBVkQsWFxFxycfnhZrH_CAw"}}',
)
export const jsonSchemaCredentialOrg = JSON.parse(
  '{"@context":["https://www.w3.org/2018/credentials/v1","https://www.w3.org/2018/credentials/examples/v1"],"id":"did:web:bcccdd780017.ngrok-free.app","type":["VerifiableCredential","JsonSchemaCredential"],"issuer":"did:web:bcccdd780017.ngrok-free.app","issuanceDate":"2025-07-25T16:08:36.216Z","expirationDate":"2026-07-25T16:08:36.216Z","credentialSubject":{"type":"JsonSchema","jsonSchema":{"$ref":"https://idx.testnet.verana.network/verana/cs/v1/js/133"},"digestSRI":"sha256-/b7WeXeiC2s1+IUcjCtQH+wapjyS3iFpOMg9V63ZvKE=","id":"https://idx.testnet.verana.network/verana/cs/v1/js/133"},"credentialSchema":{"id":"https://www.w3.org/ns/credentials/json-schema/v2.json","type":"JsonSchema","digestSRI":"sha256-uhDF+eHn125oXYJUw46bbw/YJZxeyMPowWbJlTVPxnk="},"proof":{"verificationMethod":"did:web:bcccdd780017.ngrok-free.app#z6Mki3RxG2xc2zBeipUV8rkbbTKXJ4XCGLKPNn93atRdMzpV","type":"Ed25519Signature2018","created":"2025-07-25T16:08:37Z","proofPurpose":"assertionMethod","jws":"eyJhbGciOiJFZERTQSIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19..3uP8_BVfNi9BdRpRvIQLXO438Y9ZNsBSKygVF97NyZgkfcl5TCHXSvNa4CirTMYK4AfvXqHq-zHnGQ74-2zXDA"}}',
)

// Mock credential JSON LD
export const jscCredentialService = JSON.parse(
  '{"@context":["https://www.w3.org/2018/credentials/v1","https://www.w3.org/2018/credentials/examples/v1"],"id":"did:web:d6a1950112a2.ngrok-free.app","type":["VerifiableCredential","VerifiableTrustCredential"],"issuer":"did:web:d6a1950112a2.ngrok-free.app","issuanceDate":"2025-11-19T15:52:45.519Z","expirationDate":"2035-11-17T15:52:45.519Z","credentialSubject":{"name":"Chatbot","type":"demo","description":"Somedescription","logo":"data:image/png;base64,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","minimumAgeRequired":18,"termsAndConditions":"https://example.com/terms","privacyPolicy":"https://example.com/privacy","id":"did:web:d6a1950112a2.ngrok-free.app"},"credentialSchema":{"id":"https://d6a1950112a2.ngrok-free.app/vt/schemas-example-service-jsc.json","type":"JsonSchemaCredential"},"proof":{"verificationMethod":"did:web:d6a1950112a2.ngrok-free.app#z6MkhXBUuECFcNMZDSCUcgHrDvgFhAamhYmP9YnbjwfEmrWA","type":"Ed25519Signature2020","created":"2025-11-19T15:52:46Z","proofPurpose":"assertionMethod","proofValue":"zqkdQS85DmQmtrf7sni3Smc8dtKWJB9wYe8u8jup37LHkE3ajK8WqUNsupRNtcRKMVnfEjquF9iEcvB1VWsxcmGJ"}}',
)
export const credentialDidDocument = JSON.parse(
  '{"@context":["https://w3id.org/did/v1","https://w3id.org/security/multikey/v1","https://w3id.org/security/suites/ed25519-2020/v1","https://w3id.org/security/suites/x25519-2019/v1","https://identity.foundation/linked-vp/contexts/v1"],"id":"did:web:d6a1950112a2.ngrok-free.app","verificationMethod":[{"controller":"did:web:d6a1950112a2.ngrok-free.app","id":"did:web:d6a1950112a2.ngrok-free.app#z6MkhXBUuECFcNMZDSCUcgHrDvgFhAamhYmP9YnbjwfEmrWA","publicKeyMultibase":"z6MkhXBUuECFcNMZDSCUcgHrDvgFhAamhYmP9YnbjwfEmrWA","type":"Ed25519VerificationKey2020"},{"controller":"did:web:d6a1950112a2.ngrok-free.app","id":"did:web:d6a1950112a2.ngrok-free.app#key-agreement-1","publicKeyMultibase":"z6LSqYF4duAZPb7jGoYfT8NuQvWMon2oS5xJVy7PzjTEfoSE","type":"Multikey"}],"service":[{"id":"did:web:d6a1950112a2.ngrok-free.app#did-communication","serviceEndpoint":"wss://d6a1950112a2.ngrok-free.app","type":"did-communication","priority":0,"recipientKeys":["did:web:d6a1950112a2.ngrok-free.app#key-agreement-1"],"routingKeys":[],"accept":["didcomm/aip2;env=rfc19"]},{"id":"did:web:d6a1950112a2.ngrok-free.app#vpr-ecs-service-c-vp","serviceEndpoint":"https://d6a1950112a2.ngrok-free.app/vt/ecs-service-c-vp.json","type":"LinkedVerifiablePresentation"},{"id":"did:web:d6a1950112a2.ngrok-free.app#vpr-ecs-org-c-vp","serviceEndpoint":"https://d6a1950112a2.ngrok-free.app/vt/ecs-org-c-vp.json","type":"LinkedVerifiablePresentation"},{"id":"did:web:d6a1950112a2.ngrok-free.app#anoncreds","serviceEndpoint":"https://d6a1950112a2.ngrok-free.app/anoncreds/v1","type":"AnonCredsRegistry"}],"authentication":["did:web:d6a1950112a2.ngrok-free.app#z6MkhXBUuECFcNMZDSCUcgHrDvgFhAamhYmP9YnbjwfEmrWA"],"assertionMethod":["did:web:d6a1950112a2.ngrok-free.app#z6MkhXBUuECFcNMZDSCUcgHrDvgFhAamhYmP9YnbjwfEmrWA"],"keyAgreement":["did:web:d6a1950112a2.ngrok-free.app#key-agreement-1"]}',
)
export const mockResolverCredentialDid = {
  didResolutionMetadata: {},
  didDocumentMetadata: {},
  didDocument: credentialDidDocument,
}
export const jsCredentialService = JSON.parse(
  '{"@context":["https://www.w3.org/2018/credentials/v1","https://www.w3.org/2018/credentials/examples/v1"],"id":"https://d6a1950112a2.ngrok-free.app/vt/schemas-example-service-jsc.json","type":["VerifiableCredential","JsonSchemaCredential"],"issuer":"did:web:d6a1950112a2.ngrok-free.app","issuanceDate":"2025-11-19T15:52:51.010Z","expirationDate":"2035-11-17T15:52:51.010Z","credentialSubject":{"type":"JsonSchema","jsonSchema":{"$ref":"https://d6a1950112a2.ngrok-free.app/vt/cs/v1/js/ecs-service"},"digestSRI":"sha256-xuC2x6nWNey2n88JDjSdFrPTsWnkerzzYzru7io/uXA=","id":"https://d6a1950112a2.ngrok-free.app/vt/cs/v1/js/ecs-service"},"credentialSchema":{"id":"https://www.w3.org/ns/credentials/json-schema/v2.json","type":"JsonSchema","digestSRI":"sha256-qm/TCo3y3vnDW3lvcF42wTannkJbyU+uUxWHyl23NKM="},"proof":{"verificationMethod":"did:web:d6a1950112a2.ngrok-free.app#z6MkhXBUuECFcNMZDSCUcgHrDvgFhAamhYmP9YnbjwfEmrWA","type":"Ed25519Signature2020","created":"2025-11-19T15:52:52Z","proofPurpose":"assertionMethod","proofValue":"z5ZkpyhyqFc7VN9sQHZdZkFcynatmhNhXf17XXq8N3sG2Hf4Rz49zXr8dt4dvDke42a83TG8BhSwcc2uRbGoD34EP"}}',
)
export const ecsService = {
  schema:
    '{"$id":"https://d6a1950112a2.ngrok-free.app/vt/cs/v1/js/ecs-service","$schema":"https://json-schema.org/draft/2020-12/schema","title":"ServiceCredential","description":"ServiceCredential using JsonSchema","type":"object","properties":{"credentialSubject":{"type":"object","properties":{"id":{"type":"string","format":"uri"},"name":{"type":"string","minLength":1,"maxLength":512},"type":{"type":"string","minLength":1,"maxLength":128},"description":{"type":"string","minLength":0,"maxLength":4096},"logo":{"type":"string","contentEncoding":"base64","contentMediaType":"image/png"},"minimumAgeRequired":{"type":"number","minimum":0,"exclusiveMaximum":150},"termsAndConditions":{"type":"string","format":"uri","maxLength":2048},"termsAndConditionsHash":{"type":"string"},"privacyPolicy":{"type":"string","format":"uri","maxLength":2048},"privacyPolicyHash":{"type":"string"}},"required":["id","name","type","description","logo","minimumAgeRequired","termsAndConditions","privacyPolicy"]}}}',
}

// Shared fetch mock responses for did:web:bcccdd780017.ngrok-free.app integration tests
export const integrationMockResponses = {
  'https://bcccdd780017.ngrok-free.app/self-tr/ecs-service-c-vp.json': {
    ok: true,
    status: 200,
    data: linkedVpService,
  },
  'https://bcccdd780017.ngrok-free.app/self-tr/ecs-org-c-vp.json': {
    ok: true,
    status: 200,
    data: linkedVpOrg,
  },
  'https://bcccdd780017.ngrok-free.app/self-tr/schemas-example-service.json': {
    ok: true,
    status: 200,
    data: jsonSchemaCredentialService,
  },
  'https://bcccdd780017.ngrok-free.app/self-tr/schemas-example-org.json': {
    ok: true,
    status: 200,
    data: jsonSchemaCredentialOrg,
  },
  'https://idx.testnet.verana.network/v4/participant/list?did=did%3Aweb%3Abcccdd780017.ngrok-free.app&role=ISSUER&schema_id=133&when=2025-09-03T13%3A50%3A33.394Z':
    { ok: true, status: 200, data: mockParticipant },
  'https://idx.testnet.verana.network/v4/participant/list?did=did%3Aweb%3Abcccdd780017.ngrok-free.app&role=ISSUER&schema_id=132&when=2025-09-03T13%3A50%3A32.354Z':
    { ok: true, status: 200, data: mockParticipant },
}
