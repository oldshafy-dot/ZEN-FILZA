#ifndef ZEN_SECURITY_H
#define ZEN_SECURITY_H

#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonHMAC.h>
#import <CommonCrypto/CommonDigest.h>

#define YOUR_SERVER_URL @"https://api.shafay.site"
#define ZEN_APP_ID @"zenv1"

static inline NSString *ZENServerBaseURL(void) {
    return YOUR_SERVER_URL;
}

static inline NSString *ZENServerConfigURL(void) {
    return [NSString stringWithFormat:@"%@/config", YOUR_SERVER_URL];
}

static NSString *const ZENSessionKeyDefaults = @"zen_session_key_v2";
static NSString *const ZENSessionTokenDefaults = @"zen_session_token_v2";
static NSString *const ZENSessionEncKeyDefaults = @"zen_session_enc_key_v2";

static inline void ZENSetSessionCreds(NSString *key, NSString *tok, NSString *encKey) {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    [ud setObject:(key ?: @"") forKey:ZENSessionKeyDefaults];
    [ud setObject:(tok ?: @"") forKey:ZENSessionTokenDefaults];
    [ud setObject:(encKey ?: @"") forKey:ZENSessionEncKeyDefaults];
    [ud synchronize];
}

static inline NSString *ZENGetSessionKey(void) {
    return [[NSUserDefaults standardUserDefaults] stringForKey:ZENSessionKeyDefaults] ?: @"";
}

static inline NSString *ZENGetSessionToken(void) {
    return [[NSUserDefaults standardUserDefaults] stringForKey:ZENSessionTokenDefaults] ?: @"";
}

static inline NSString *ZENGetSessionEncKey(void) {
    return [[NSUserDefaults standardUserDefaults] stringForKey:ZENSessionEncKeyDefaults] ?: @"";
}

static inline NSString *ZENBinaryIntegrityHash(void) { return @""; }
static inline BOOL ZENIsBeingDebugged(void) { return NO; }
static inline void ZENEnforceAntiTamper(void) {}

static inline NSString *ZENHMACSHA256Hex(NSString *secret, NSString *message) {
    NSData *keyData = [secret dataUsingEncoding:NSUTF8StringEncoding] ?: [NSData data];
    NSData *msgData = [message dataUsingEncoding:NSUTF8StringEncoding] ?: [NSData data];
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CCHmac(kCCHmacAlgSHA256, keyData.bytes, keyData.length, msgData.bytes, msgData.length, digest);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (NSUInteger i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

static inline void ZENSignRequest(NSMutableURLRequest *req, NSString *hwid) {
    if (!req) return;
    [req setValue:ZEN_APP_ID forHTTPHeaderField:@"X-App-Id"];
    if (!hwid.length) return;

    // The backend normalizes every license key with trim + uppercase before
    // creating/verifying the session and before computing the expected HMAC.
    // The key field does not autocapitalize, so normalize here too — otherwise
    // lowercase-containing keys produce a different signature ("Bad Signature"
    // and empty signed /config + v2 function responses).
    NSString *key = [[ZENGetSessionKey() stringByTrimmingCharactersInSet:
                      [NSCharacterSet whitespaceAndNewlineCharacterSet]] uppercaseString] ?: @"";
    NSString *tok = ZENGetSessionToken();
    NSString *encKey = ZENGetSessionEncKey();
    if (!key.length || !tok.length || !encKey.length) return;

    NSString *ts = [NSString stringWithFormat:@"%ld", (long)[[NSDate date] timeIntervalSince1970]];
    NSString *path = req.URL.path.length ? req.URL.path : @"/";
    NSString *msg = [NSString stringWithFormat:@"%@|%@|%@|%@", path, ts, hwid, key];
    NSString *sig = ZENHMACSHA256Hex(encKey, msg);

    [req setValue:key forHTTPHeaderField:@"X-Auth-Key"];
    [req setValue:hwid forHTTPHeaderField:@"X-HWID"];
    [req setValue:tok forHTTPHeaderField:@"X-Session-Token"];
    [req setValue:ts forHTTPHeaderField:@"X-TS"];
    [req setValue:sig forHTTPHeaderField:@"X-Sig"];
}

static inline NSData *ZENDecryptPayload(NSData *data, NSHTTPURLResponse *resp) {
    if (!data.length || !resp) return data;

    NSString *encrypted = [resp.allHeaderFields[@"X-Encrypted"] description];
    if (![encrypted isEqualToString:@"1"]) return data;

    NSString *encKey = ZENGetSessionEncKey();
    NSString *tok = ZENGetSessionToken();
    if (!encKey.length || !tok.length) return data;

    NSData *keyData = [encKey dataUsingEncoding:NSUTF8StringEncoding];
    NSData *nonceData = [[tok substringToIndex:MIN((NSUInteger)32, tok.length)] dataUsingEncoding:NSUTF8StringEncoding];
    if (!keyData.length || !nonceData.length) return data;

    NSMutableData *out = [NSMutableData dataWithLength:data.length];
    const uint8_t *src = data.bytes;
    uint8_t *dst = out.mutableBytes;

    for (NSUInteger offset = 0; offset < data.length; offset += 32) {
        uint32_t block = (uint32_t)(offset / 32);
        uint8_t blockBytes[4] = {
            (uint8_t)((block >> 24) & 0xff),
            (uint8_t)((block >> 16) & 0xff),
            (uint8_t)((block >> 8) & 0xff),
            (uint8_t)(block & 0xff)
        };

        CC_SHA256_CTX ctx;
        CC_SHA256_Init(&ctx);
        CC_SHA256_Update(&ctx, keyData.bytes, (CC_LONG)keyData.length);
        CC_SHA256_Update(&ctx, nonceData.bytes, (CC_LONG)nonceData.length);
        CC_SHA256_Update(&ctx, blockBytes, 4);

        uint8_t ks[CC_SHA256_DIGEST_LENGTH];
        CC_SHA256_Final(ks, &ctx);

        NSUInteger count = MIN((NSUInteger)32, data.length - offset);
        for (NSUInteger j = 0; j < count; j++) {
            dst[offset + j] = src[offset + j] ^ ks[j];
        }
    }

    return out;
}

static inline NSURLSession *ZENSecureSession(void) {
    return [NSURLSession sharedSession];
}

#endif
