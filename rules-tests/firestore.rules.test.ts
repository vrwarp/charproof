import { afterAll, beforeAll, beforeEach, describe, it } from 'vitest'
import { assertFails, assertSucceeds, type RulesTestEnvironment } from '@firebase/rules-unit-testing'
import { deleteDoc, doc, getDoc, setDoc, updateDoc } from 'firebase/firestore'
import { createRulesTestEnv } from './testEnv'

let env: RulesTestEnvironment

beforeAll(async () => {
  env = await createRulesTestEnv()
})

afterAll(async () => {
  await env?.cleanup()
})

beforeEach(async () => {
  await env.clearFirestore()
})

describe('per-user key material', () => {
  it('is reachable only by its owner', async () => {
    await env.withSecurityRulesDisabled(async (ctx) => {
      await setDoc(doc(ctx.firestore(), 'users/alice/account_keys/default'), { activeAmkId: 'a', devices: {}, keyring: {} })
    })
    await assertSucceeds(getDoc(doc(env.authenticatedContext('alice').firestore(), 'users/alice/account_keys/default')))
    await assertFails(getDoc(doc(env.authenticatedContext('mallory').firestore(), 'users/alice/account_keys/default')))
  })
})

describe('chaff pool', () => {
  it('is read-only to clients', async () => {
    await assertFails(setDoc(doc(env.authenticatedContext('alice').firestore(), 'chaff_pool/current'), { ids: ['x'] }))
  })
})

describe('ledger events', () => {
  it('are immutable once written', async () => {
    await env.withSecurityRulesDisabled(async (ctx) => {
      await setDoc(doc(ctx.firestore(), 'polls/p1/events/e1'), { encryptedData: 'ct', iv: 'iv' })
    })
    const ref = doc(env.authenticatedContext('alice').firestore(), 'polls/p1/events/e1')
    await assertFails(updateDoc(ref, { encryptedData: 'tampered' }))
    await assertFails(deleteDoc(ref))
  })
})
