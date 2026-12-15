import twoFA from '../src/2FA';

describe('2FA Tests', () => {

  describe('generateSecret()', () => {

    test('should return string', () => {
      const secret = twoFA.generateSecret();
      expect(typeof secret).toBe('string');
    });

    test('should generate 26 char long secret without arg', () => {
      const secret = twoFA.generateSecret();
      expect(secret.length).toBe(26);
    });

    test('should generate 32 char long secret with arg 20', () => {
      const secret = twoFA.generateSecret(20);
      expect(secret.length).toBe(32);
    });

  });

  describe('generateHOTP()', () => {

    test('should return string', () => {
      const secret = twoFA.generateSecret();
      const counter: number = Math.floor(Date.now() / 30000);
      const hotp = twoFA.generateHOTP(secret, counter);
      expect(typeof hotp).toBe('string');
    });

    test('should generate 6 char long number without arg', () => {
      const secret = twoFA.generateSecret();
      const counter: number = Math.floor(Date.now() / 30000);
      const hotp = twoFA.generateHOTP(secret, counter);
      expect(hotp.length).toBe(6);
    });

    test(`should generate a correct length token with random arg`, () => {
      const secret = twoFA.generateSecret();
      const counter: number = Math.floor(Date.now() / 30000);
      for (let i = 0; i < 10000; i++) {
        const length = Math.floor(Math.random() * 9) + 1
        const hotp = twoFA.generateHOTP(secret, counter, length);
        expect(hotp.length).toBe(length);
      }
    })

    // Base32 of "12345678901234567890" (RFC 4226 Appendix D test secret)
    const rfcSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

    test('should match RFC 4226 Appendix D test values', () => {
      const expected = [
        '755224', '287082', '359152', '969429', '338314',
        '254676', '287922', '162583', '399871', '520489',
      ];
      expected.forEach((hotp, counter) => {
        expect(twoFA.generateHOTP(rfcSecret, counter)).toBe(hotp);
      });
    });

    test('should encode counters >= 2^31 as 8-byte integers', () => {
      expect(twoFA.generateHOTP(rfcSecret, 2 ** 31 - 1)).toBe('223505');
      expect(twoFA.generateHOTP(rfcSecret, 2 ** 31)).toBe('197202');
      expect(twoFA.generateHOTP(rfcSecret, 2 ** 32)).toBe('999456');
      expect(twoFA.generateHOTP(rfcSecret, 2 ** 32 + 5)).toBe('250721');
    });

    test('should not wrap counters modulo 2^32', () => {
      expect(twoFA.generateHOTP(rfcSecret, 2 ** 32))
        .not.toBe(twoFA.generateHOTP(rfcSecret, 0));
      expect(twoFA.generateHOTP(rfcSecret, 2 ** 32 + 5))
        .not.toBe(twoFA.generateHOTP(rfcSecret, 5));
    });

    test('should throw on invalid counters', () => {
      for (const counter of [-1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
        expect(() => twoFA.generateHOTP(rfcSecret, counter)).toThrow(RangeError);
      }
    });

  });

  describe('generateTOTP()', () => {

    test('should return string', () => {
      const secret = twoFA.generateSecret();
      const totp = twoFA.generateTOTP(secret);
      expect(typeof totp).toBe('string');
    });

    test('should generate present token without arg', () => {
      const secret = twoFA.generateSecret();
      const counter: number = Math.floor(Date.now() / 30000);

      const hotp = twoFA.generateHOTP(secret, counter);
      const totp = twoFA.generateTOTP(secret);
      expect(totp).toBe(hotp);
    });

    test('should generate past token with arg -1', () => {
      const secret = twoFA.generateSecret();
      const counter: number = Math.floor(Date.now() / 30000);

      const hotp = twoFA.generateHOTP(secret, (counter - 1));
      const totp = twoFA.generateTOTP(secret, -1);
      expect(totp).toBe(hotp);
    });

    test('should generate future token with arg 1', () => {
      const secret = twoFA.generateSecret();
      const counter: number = Math.floor(Date.now() / 30000);

      const hotp = twoFA.generateHOTP(secret, (counter + 1));
      const totp = twoFA.generateTOTP(secret, 1);
      expect(totp).toBe(hotp);
    });

  });

  describe('verifyTOTP()', () => {

    test('should return boolean', () => {
      const secret = twoFA.generateSecret();
      const verify = twoFA.verifyTOTP('111111', secret);
      expect(typeof verify).toBe('boolean');
    });

    test('should return false with incorrect token', () => {
      const secret = twoFA.generateSecret();
      const verify = twoFA.verifyTOTP('111111', secret);
      expect(verify).toBeFalsy();
    });

    test('should return false with incorrect secret', () => {
      const secret = twoFA.generateSecret();
      const secret2 = twoFA.generateSecret();
      const totp = twoFA.generateTOTP(secret);
      const verify = twoFA.verifyTOTP(totp, secret2);
      expect(verify).toBeFalsy();
    });

    test('should return false with too large window size', () => {
      const secret = twoFA.generateSecret();
      const totp = twoFA.generateTOTP(secret);
      const verify = twoFA.verifyTOTP(totp, secret, 15);
      expect(verify).toBeFalsy();
    });

    test('should return true with correct present token', () => {
      const secret = twoFA.generateSecret();
      const totp = twoFA.generateTOTP(secret);
      const verify = twoFA.verifyTOTP(totp, secret);
      expect(verify).toBeTruthy();
    });

    test('should return true with correct past token', () => {
      const secret = twoFA.generateSecret();
      const totp = twoFA.generateTOTP(secret, -1);
      const verify = twoFA.verifyTOTP(totp, secret);
      expect(verify).toBeTruthy();
    });

    test('should return true with correct future token', () => {
      const secret = twoFA.generateSecret();
      const totp = twoFA.generateTOTP(secret, 1);
      const verify = twoFA.verifyTOTP(totp, secret);
      expect(verify).toBeTruthy();
    });

  });

});
