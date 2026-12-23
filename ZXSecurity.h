#ifndef ZX_SECURITY_H
#define ZX_SECURITY_H

#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonHMAC.h>
#import <CommonCrypto/CommonDigest.h>

#define YOUR_SERVER_URL @"http://160.236.59.84:5000"

static inline NSString *ZXServerBaseURL(void) {
    return YOUR_SERVER_URL;
}

static inline NSString *ZXServerConfigURL(void) {
    return [NSString stringWithFormat:@"%@/config", YOUR_SERVER_URL];
}

static NSString *const ZXSessionKeyDefaults = @"zx_session_key_v2";
static NSString *const ZXSessionTokenDefaults = @"zx_session_token_v2";
static NSString *const ZXSessionEncKeyDefaults = @"zx_session_enc_key_v2";

static inline void ZXSetSessionCreds(NSString *key, NSString *tok, NSString *encKey) {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    [ud setObject:(key ?: @"") forKey:ZXSessionKeyDefaults];
    [ud setObject:(tok ?: @"") forKey:ZXSessionTokenDefaults];
    [ud setObject:(encKey ?: @"") forKey:ZXSessionEncKeyDefaults];
    [ud synchronize];
}

static inline NSString *ZXGetSessionKey(void) {
    return [[NSUserDefaults standardUserDefaults] stringForKey:ZXSessionKeyDefaults] ?: @"";
}

static inline NSString *ZXGetSessionToken(void) {
    return [[NSUserDefaults standardUserDefaults] stringForKey:ZXSessionTokenDefaults] ?: @"";
}

static inline NSString *ZXGetSessionEncKey(void) {
    return [[NSUserDefaults standardUserDefaults] stringForKey:ZXSessionEncKeyDefaults] ?: @"";
}

static inline NSString *ZXBinaryIntegrityHash(void) { return @""; }
static inline BOOL ZXIsBeingDebugged(void) { return NO; }
static inline void ZXEnforceAntiTamper(void) {}

static inline NSString *ZXHMACSHA256Hex(NSString *secret, NSString *message) {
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

static inline void ZXSignRequest(NSMutableURLRequest *req, NSString *hwid) {
    if (!req || !hwid.length) return;

    NSString *key = ZXGetSessionKey();
    NSString *tok = ZXGetSessionToken();
    NSString *encKey = ZXGetSessionEncKey();
    if (!key.length || !tok.length || !encKey.length) return;

    NSString *ts = [NSString stringWithFormat:@"%ld", (long)[[NSDate date] timeIntervalSince1970]];
    NSString *path = req.URL.path.length ? req.URL.path : @"/";
    NSString *msg = [NSString stringWithFormat:@"%@|%@|%@|%@", path, ts, hwid, key];
    NSString *sig = ZXHMACSHA256Hex(encKey, msg);

    [req setValue:key forHTTPHeaderField:@"X-Auth-Key"];
    [req setValue:hwid forHTTPHeaderField:@"X-HWID"];
    [req setValue:tok forHTTPHeaderField:@"X-Session-Token"];
    [req setValue:ts forHTTPHeaderField:@"X-TS"];
    [req setValue:sig forHTTPHeaderField:@"X-Sig"];
}

static inline NSData *ZXDecryptPayload(NSData *data, NSHTTPURLResponse *resp) {
    if (!data.length || !resp) return data;

    NSString *encrypted = [resp.allHeaderFields[@"X-Encrypted"] description];
    if (![encrypted isEqualToString:@"1"]) return data;

    NSString *encKey = ZXGetSessionEncKey();
    NSString *tok = ZXGetSessionToken();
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

static inline NSURLSession *ZXSecureSession(void) {
    return [NSURLSession sharedSession];
}

#endif
