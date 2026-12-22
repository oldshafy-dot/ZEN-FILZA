#ifndef ZX_SECURITY_H
#define ZX_SECURITY_H

#import <Foundation/Foundation.h>

// Set your own server URL & port here:
#define YOUR_SERVER_URL @"http://YOUR_SERVER_IP:YOUR_PORT"

static inline NSString *ZXServerBaseURL(void) {
    return YOUR_SERVER_URL;
}

static inline NSString *ZXServerConfigURL(void) {
    return [NSString stringWithFormat:@"%@/config", YOUR_SERVER_URL];
}

static inline void ZXSetSessionCreds(NSString *key, NSString *tok, NSString *encKey) {
    (void)key; (void)tok; (void)encKey;
}

static inline NSString *ZXGetSessionKey(void) { return @""; }
static inline NSString *ZXGetSessionToken(void) { return @""; }
static inline NSString *ZXGetSessionEncKey(void) { return @""; }
static inline NSString *ZXBinaryIntegrityHash(void) { return @""; }
static inline BOOL ZXIsBeingDebugged(void) { return NO; }
static inline void ZXEnforceAntiTamper(void) {}

static inline void ZXSignRequest(NSMutableURLRequest *req, NSString *hwid) {
    (void)req; (void)hwid;
}

static inline NSData *ZXDecryptPayload(NSData *data, NSHTTPURLResponse *resp) {
    (void)resp;
    return data;
}

static inline NSURLSession *ZXSecureSession(void) {
    return [NSURLSession sharedSession];
}

#endif
