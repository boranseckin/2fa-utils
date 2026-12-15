import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import twoFA from '../src/2FA.ts';

describe('2FA Tests', () => {

  describe('generateSecret()', () => {

    test('should return string', () => {
      const secret = twoFA.generateSecret();
      assert.equal(typeof secret, 'string');
    });

    test('should generate 26 char long secret without arg', () => {
      const secret = twoFA.generateSecret();
      assert.equal(secret.length, 26);
    });

    test('should generate 32 char long secret with arg 20', () => {
      const secret = twoFA.generateSecret(20);
      assert.equal(secret.length, 32);
    });

  });

  describe('generateHOTP()', () => {

    test('should return string', () => {
      const secret = twoFA.generateSecret();
      const counter: number = Math.floor(Date.now() / 30000);
      const hotp = twoFA.generateHOTP(secret, counter);
      assert.equal(typeof hotp, 'string');
    });

    test('should generate 6 char long number without arg', () => {
      const secret = twoFA.generateSecret();
      const counter: number = Math.floor(Date.now() / 30000);
      const hotp = twoFA.generateHOTP(secret, counter);
      assert.equal(hotp.length, 6);
    });

    test('should generate a correct length token with random arg', () => {
      const secret = twoFA.generateSecret();
      const counter: number = Math.floor(Date.now() / 30000);
      for (let i = 0; i < 10000; i++) {
        const length = Math.floor(Math.random() * 9) + 1;
        const hotp = twoFA.generateHOTP(secret, counter, length);
        assert.equal(hotp.length, length);
      }
    });

    // Base32 of "12345678901234567890" (RFC 4226 Appendix D test secret)
    const rfcSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

    test('should match RFC 4226 Appendix D test values', () => {
      const expected = [
        '755224', '287082', '359152', '969429', '338314',
        '254676', '287922', '162583', '399871', '520489',
      ];
      expected.forEach((hotp, counter) => {
        assert.equal(twoFA.generateHOTP(rfcSecret, counter), hotp);
      });
    });

    test('should encode counters >= 2^31 as 8-byte integers', () => {
      assert.equal(twoFA.generateHOTP(rfcSecret, 2 ** 31 - 1), '223505');
      assert.equal(twoFA.generateHOTP(rfcSecret, 2 ** 31), '197202');
      assert.equal(twoFA.generateHOTP(rfcSecret, 2 ** 32), '999456');
      assert.equal(twoFA.generateHOTP(rfcSecret, 2 ** 32 + 5), '250721');
    });

    test('should not wrap counters modulo 2^32', () => {
      assert.notEqual(
        twoFA.generateHOTP(rfcSecret, 2 ** 32),
        twoFA.generateHOTP(rfcSecret, 0),
      );
      assert.notEqual(
        twoFA.generateHOTP(rfcSecret, 2 ** 32 + 5),
        twoFA.generateHOTP(rfcSecret, 5),
      );
    });

    test('should throw on invalid counters', () => {
      for (const counter of [-1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
        assert.throws(() => twoFA.generateHOTP(rfcSecret, counter), RangeError);
      }
    });

  });

  describe('generateTOTP()', () => {

    test('should return string', () => {
      const secret = twoFA.generateSecret();
      const totp = twoFA.generateTOTP(secret);
      assert.equal(typeof totp, 'string');
    });

    test('should generate present token without arg', () => {
      const secret = twoFA.generateSecret();
      const counter: number = Math.floor(Date.now() / 30000);

      const hotp = twoFA.generateHOTP(secret, counter);
      const totp = twoFA.generateTOTP(secret);
      assert.equal(totp, hotp);
    });

    test('should generate past token with arg -1', () => {
      const secret = twoFA.generateSecret();
      const counter: number = Math.floor(Date.now() / 30000);

      const hotp = twoFA.generateHOTP(secret, (counter - 1));
      const totp = twoFA.generateTOTP(secret, -1);
      assert.equal(totp, hotp);
    });

    test('should generate future token with arg 1', () => {
      const secret = twoFA.generateSecret();
      const counter: number = Math.floor(Date.now() / 30000);

      const hotp = twoFA.generateHOTP(secret, (counter + 1));
      const totp = twoFA.generateTOTP(secret, 1);
      assert.equal(totp, hotp);
    });

  });

  describe('verifyTOTP()', () => {

    test('should return boolean', () => {
      const secret = twoFA.generateSecret();
      const verify = twoFA.verifyTOTP('111111', secret);
      assert.equal(typeof verify, 'boolean');
    });

    test('should return false with incorrect token', () => {
      const secret = twoFA.generateSecret();
      const verify = twoFA.verifyTOTP('111111', secret);
      assert.equal(verify, false);
    });

    test('should return false with incorrect secret', () => {
      const secret = twoFA.generateSecret();
      const secret2 = twoFA.generateSecret();
      const totp = twoFA.generateTOTP(secret);
      const verify = twoFA.verifyTOTP(totp, secret2);
      assert.equal(verify, false);
    });

    test('should return false with too large window size', () => {
      const secret = twoFA.generateSecret();
      const totp = twoFA.generateTOTP(secret);
      const verify = twoFA.verifyTOTP(totp, secret, 15);
      assert.equal(verify, false);
    });

    test('should return true with correct present token', () => {
      const secret = twoFA.generateSecret();
      const totp = twoFA.generateTOTP(secret);
      const verify = twoFA.verifyTOTP(totp, secret);
      assert.equal(verify, true);
    });

    test('should return true with correct past token', () => {
      const secret = twoFA.generateSecret();
      const totp = twoFA.generateTOTP(secret, -1);
      const verify = twoFA.verifyTOTP(totp, secret);
      assert.equal(verify, true);
    });

    test('should return true with correct future token', () => {
      const secret = twoFA.generateSecret();
      const totp = twoFA.generateTOTP(secret, 1);
      const verify = twoFA.verifyTOTP(totp, secret);
      assert.equal(verify, true);
    });

  });

});
