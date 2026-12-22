import { describe, expect, it } from 'vitest'

import { integrationDidDoc, linkedVpService, resolverFor, verify } from '../__mocks__'

const resolver = resolverFor({ [integrationDidDoc.id]: integrationDidDoc })

const stripJwsPadding = (value: unknown): unknown =>
  JSON.parse(JSON.stringify(value), (key, v) =>
    key === 'jws' && typeof v === 'string' ? v.replace(/=+$/u, '') : v,
  )

describe('JWS base64url padding tolerance', () => {
  it('verifies unpadded JWS signatures (RFC 7515)', async () => {
    const { result, error } = await verify(stripJwsPadding(linkedVpService), resolver)
    expect(error).toBeUndefined()
    expect(result).toBe(true)
  })

  it('still verifies legacy padded JWS signatures', async () => {
    const { result, error } = await verify(linkedVpService, resolver)
    expect(error).toBeUndefined()
    expect(result).toBe(true)
  })
})
