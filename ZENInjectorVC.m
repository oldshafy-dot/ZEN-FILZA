#import "ZENInjectorVC.h"
#import "WQJesterBridge.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import "ZENFileService.h"
#import "ZENSecurity.h"
#import "ZENTheme.h"
#import "ZENUpdateManager.h"
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <CFNetwork/CFNetwork.h>
#import <UserNotifications/UserNotifications.h>
#import <ifaddrs.h>
#import <net/if.h>
#import <AVFoundation/AVFoundation.h>
#import <AudioToolbox/AudioToolbox.h>
#import <QuartzCore/QuartzCore.h>
#import <ImageIO/ImageIO.h>
#import <PhotosUI/PhotosUI.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <sys/mount.h>
#import <sys/stat.h>
#import <zlib.h>

#define kServerBase ZENServerBaseURL()
#define kCfgURL     ZENServerConfigURL()

static NSString *ZENNormalizeServerURL(NSString *url) {
    if (![url isKindOfClass:NSString.class] || url.length == 0) return @"";
    NSString *base = kServerBase;
    NSArray<NSString *> *placeholders = @[@"http://YOUR_SERVER_IP:YOUR_PORT", @"https://YOUR_SERVER_IP:YOUR_PORT", @"http://YOUR_SERVER_IP", @"https://YOUR_SERVER_IP"];
    for (NSString *placeholder in placeholders) {
        if ([url hasPrefix:placeholder]) return [base stringByAppendingString:[url substringFromIndex:placeholder.length]];
    }
    return url;
}

static NSString *const kSavedKey      = @"zen_auth_key_v1";
static NSString *const kSaveKeyToggle = @"zen_save_key_toggle";
static NSString *const kKeyCreatedAt  = @"zen_key_created_at";
static NSString *const kKeyExpiresAt  = @"zen_key_expires_at";
static NSString *const kKeyTier       = @"zen_key_tier";

// Symbol-salted anti-crack shield ($%@#*&!^~)
static NSString *const ZENSymSalt = @"$%@#*&!^~";
static BOOL ZENAntiCrackCheck(void) {
    struct stat sb;
    if (stat("/Applications/Cydia.app", &sb) == 0 || stat("/Library/MobileSubstrate/MobileSubstrate.dylib", &sb) == 0) return NO;
    if (stat("/usr/lib/TweakInject", &sb) == 0 || stat("/var/jb", &sb) == 0) return NO;
    return YES;
}

#include <arpa/inet.h>
#include <sys/utsname.h>

static NSString *ZENDeviceModelName(void) {
    struct utsname u;
    uname(&u);
    NSString *code = [NSString stringWithCString:u.machine encoding:NSUTF8StringEncoding] ?: @"iPhone";
    NSDictionary *map = @{
        @"iPhone12,1":@"iPhone 11", @"iPhone12,3":@"iPhone 11 Pro", @"iPhone12,5":@"iPhone 11 Pro Max",
        @"iPhone12,8":@"iPhone SE 2",
        @"iPhone13,1":@"iPhone 12 mini", @"iPhone13,2":@"iPhone 12", @"iPhone13,3":@"iPhone 12 Pro", @"iPhone13,4":@"iPhone 12 Pro Max",
        @"iPhone14,2":@"iPhone 13 Pro", @"iPhone14,3":@"iPhone 13 Pro Max", @"iPhone14,4":@"iPhone 13 mini", @"iPhone14,5":@"iPhone 13", @"iPhone14,6":@"iPhone SE 3",
        @"iPhone14,7":@"iPhone 14", @"iPhone14,8":@"iPhone 14 Plus", @"iPhone15,2":@"iPhone 14 Pro", @"iPhone15,3":@"iPhone 14 Pro Max",
        @"iPhone15,4":@"iPhone 15", @"iPhone15,5":@"iPhone 15 Plus", @"iPhone16,1":@"iPhone 15 Pro", @"iPhone16,2":@"iPhone 15 Pro Max",
        @"iPhone17,1":@"iPhone 16 Pro", @"iPhone17,2":@"iPhone 16 Pro Max", @"iPhone17,3":@"iPhone 16", @"iPhone17,4":@"iPhone 16 Plus", @"iPhone17,5":@"iPhone 16e",
        @"iPhone18,1":@"iPhone 17 Pro", @"iPhone18,2":@"iPhone 17 Pro Max", @"iPhone18,3":@"iPhone 17", @"iPhone18,4":@"iPhone 17 Air"
    };
    return map[code] ?: code;
}

static BOOL ZENIsVPNOrProxyActive(void) {
    NSMutableSet<NSString *> *scopedVpnIfs = [NSMutableSet set];
    CFDictionaryRef proxyRef = CFNetworkCopySystemProxySettings();
    if (proxyRef) {
        NSDictionary *proxy = (__bridge_transfer NSDictionary *)proxyRef;
        if (([proxy[@"HTTPEnable"] boolValue] && [proxy[@"HTTPProxy"] length] > 0) ||
            ([proxy[@"HTTPSEnable"] boolValue] && [proxy[@"HTTPSProxy"] length] > 0) ||
            ([proxy[@"SOCKSEnable"] boolValue] && [proxy[@"SOCKSProxy"] length] > 0)) {
            return YES;
        }
        NSDictionary *scoped = proxy[@"__SCOPED__"];
        if ([scoped isKindOfClass:NSDictionary.class]) {
            for (NSString *ifName in scoped.allKeys) {
                NSString *low = ifName.lowercaseString;
                NSDictionary *ifCfg = scoped[ifName];
                if ([ifCfg isKindOfClass:NSDictionary.class] &&
                    (([ifCfg[@"HTTPEnable"] boolValue] && [ifCfg[@"HTTPProxy"] length] > 0) ||
                     ([ifCfg[@"HTTPSEnable"] boolValue] && [ifCfg[@"HTTPSProxy"] length] > 0) ||
                     ([ifCfg[@"SOCKSEnable"] boolValue] && [ifCfg[@"SOCKSProxy"] length] > 0))) {
                    return YES;
                }
                if ([low hasPrefix:@"tap"] || [low hasPrefix:@"tun"] || [low hasPrefix:@"ppp"] ||
                    [low hasPrefix:@"ipsec"] || [low hasPrefix:@"utun"]) {
                    [scopedVpnIfs addObject:low];
                }
            }
        }
    }
    if (scopedVpnIfs.count == 0) return NO;
    struct ifaddrs *interfaces = NULL;
    BOOL vpnFound = NO;
    if (getifaddrs(&interfaces) == 0) {
        for (struct ifaddrs *cur = interfaces; cur != NULL; cur = cur->ifa_next) {
            if (!(cur->ifa_flags & IFF_UP) || !(cur->ifa_flags & IFF_RUNNING) || !(cur->ifa_flags & IFF_POINTOPOINT) || !cur->ifa_name) continue;
            NSString *ifName = [NSString stringWithUTF8String:cur->ifa_name].lowercaseString;
            if (![scopedVpnIfs containsObject:ifName]) continue;
            if ([ifName hasPrefix:@"ppp"] || [ifName hasPrefix:@"tun"] || [ifName hasPrefix:@"tap"]) {
                vpnFound = YES; break;
            }
            if (cur->ifa_addr && cur->ifa_addr->sa_family == AF_INET) {
                struct sockaddr_in *sin = (struct sockaddr_in *)cur->ifa_addr;
                uint32_t ip = ntohl(sin->sin_addr.s_addr);
                uint8_t b1 = (ip >> 24) & 0xFF, b2 = (ip >> 16) & 0xFF;
                if (b1 != 127 && !(b1 == 169 && b2 == 254)) {
                    vpnFound = YES; break;
                }
            }
        }
        freeifaddrs(interfaces);
    }
    return vpnFound;
}

// Keychain-backed persistent HWID (survives uninstall & reinstall!)
static NSString* ZENGetHWID(void) {
    static NSString *cachedHwid = nil;
    if (cachedHwid.length) return cachedHwid;
    NSString *svc = @"com.jester.external.perm.id";
    NSString *acc = @"jester_device_hwid_v1";
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: svc,
        (__bridge id)kSecAttrAccount: acc,
        (__bridge id)kSecReturnData: @YES,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne
    };
    CFTypeRef result = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)query, &result) == errSecSuccess && result) {
        NSData *d = (__bridge_transfer NSData *)result;
        NSString *kcId = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
        if (kcId.length >= 16) {
            cachedHwid = kcId;
            return cachedHwid;
        }
    }
    NSString *udKey = @"com.bankai.injector.hwid";
    NSString *hwid = [[NSUserDefaults standardUserDefaults] stringForKey:udKey];
    if (!hwid.length) {
        NSString *vendor = [UIDevice currentDevice].identifierForVendor.UUIDString;
        if (!vendor.length) vendor = [[NSUUID UUID] UUIDString];
        hwid = [vendor stringByReplacingOccurrencesOfString:@"-" withString:@""].lowercaseString;
    }
    NSData *valData = [hwid dataUsingEncoding:NSUTF8StringEncoding];
    NSDictionary *addQ = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: svc,
        (__bridge id)kSecAttrAccount: acc,
        (__bridge id)kSecValueData: valData,
        (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    };
    SecItemDelete((__bridge CFDictionaryRef)@{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: svc,
        (__bridge id)kSecAttrAccount: acc
    });
    SecItemAdd((__bridge CFDictionaryRef)addQ, NULL);
    [[NSUserDefaults standardUserDefaults] setObject:hwid forKey:udKey];
    [[NSUserDefaults standardUserDefaults] synchronize];
    cachedHwid = hwid;
    return cachedHwid;
}

// ── ZEN Black / Silver / Glass design tokens (backed by ZENTheme) ──
// ZENRed is now the SHINY SILVER brand accent. For destructive / locked /
// error semantics use ZENDanger. ZENGray is now primary light text.
#define ZENBg      [ZENTheme black05]
#define ZENRed     [ZENTheme silver]
#define ZENRedDim  [ZENTheme silverDim]
#define ZENGlass   [ZENTheme glassFill]
#define ZENBorder  [ZENTheme hairline]
#define ZENGray    [ZENTheme silverHi]
#define ZENGreen   [ZENTheme success]
#define ZENDanger  [ZENTheme danger]
#define ZENDangerDim [ZENTheme dangerDim]
#define ZENSilver2 [ZENTheme silverMid]
#define ZENSilver3 [ZENTheme silverMute]

static UIImage *ZENLogoImage(void);

static NSMutableDictionary<NSString*,AVAudioPlayer*>*_gAudio;
static void ZENStopSlotSounds(void) {
    if (!NSThread.isMainThread) {
        dispatch_async(dispatch_get_main_queue(), ^{ ZENStopSlotSounds(); });
        return;
    }
    if (!_gAudio) return;
    @try {
        for (NSString *k in [_gAudio.allKeys copy]) {
            if (YES) {
                AVAudioPlayer *prev = _gAudio[k];
                if (prev.isPlaying) [prev stop];
                [_gAudio removeObjectForKey:k];
            }
        }
    } @catch (NSException *ex) {}
}
static void ZENPlayFileAtPath(NSString *path, NSString *key) {
    if (!path.length) return;
    if (!NSThread.isMainThread) {
        NSString *pCopy = [path copy], *kCopy = [key copy];
        dispatch_async(dispatch_get_main_queue(), ^{ ZENPlayFileAtPath(pCopy, kCopy); });
        return;
    }
    @try {
        if (!_gAudio) _gAudio = [NSMutableDictionary dictionary];
        ZENStopSlotSounds();
        NSError *e = nil;
        AVAudioPlayer *pl = [[AVAudioPlayer alloc] initWithContentsOfURL:[NSURL fileURLWithPath:path] error:&e];
        if (pl && !e) {
            pl.volume = 1.0;
            [_gAudio setObject:pl forKey:(key ?: path.lastPathComponent)];
            [pl play];
        }
    } @catch (NSException *ex) {}
}
static void ZENPlay(NSString*n){
    if (!n.length) return;
    if (!NSThread.isMainThread) {
        NSString *nCopy = [n copy];
        dispatch_async(dispatch_get_main_queue(), ^{ ZENPlay(nCopy); });
        return;
    }
    @try {
        if(!_gAudio)_gAudio=[NSMutableDictionary dictionary];
        ZENStopSlotSounds();
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *p = nil;
        for (NSString *ext in @[@"mp3", @"wav"]) {
            NSString *cust = [docs stringByAppendingPathComponent:[NSString stringWithFormat:@"jester_sound_%@.%@", n, ext]];
            if ([[NSFileManager defaultManager] fileExistsAtPath:cust]) { p = cust; break; }
        }
        if (!p) {
            for (NSString *ext in @[@"wav", @"mp3"]) {
                NSString *bnd = [[NSBundle mainBundle] pathForResource:n ofType:ext];
                if (bnd.length) { p = bnd; break; }
            }
        }
        if(p){
            NSError*e=nil;AVAudioPlayer*pl=[[AVAudioPlayer alloc]initWithContentsOfURL:[NSURL fileURLWithPath:p] error:&e];
            if(pl&&!e){pl.volume=1;[_gAudio setObject:pl forKey:n];[pl play];return;}
        }
    } @catch (NSException *ex) {}
    if([n isEqualToString:@"remove"])AudioServicesPlaySystemSound(1104);
    else if([n isEqualToString:@"activate"])AudioServicesPlaySystemSound(1100);
    else AudioServicesPlaySystemSound(1057);
}
static void ZENPlaySlotSound(NSString *soundUrl, NSInteger opt, NSInteger slotId, BOOL isBypass) {
    NSString *fallbackName = isBypass ? @"remove" : @"activate";
    if (soundUrl.length > 0) {
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *ext = [soundUrl.lowercaseString containsString:@".mp3"] ? @"mp3" : @"wav";
        NSString *dest = [docs stringByAppendingPathComponent:[NSString stringWithFormat:@"jester_slot_snd_%ld_%ld.%@", (long)opt, (long)slotId, ext]];
        NSString *udKey = [NSString stringWithFormat:@"jester_slot_snd_url_%ld_%ld", (long)opt, (long)slotId];
        NSString *prev = [[NSUserDefaults standardUserDefaults] stringForKey:udKey] ?: @"";
        if ([prev isEqualToString:soundUrl] && [[NSFileManager defaultManager] fileExistsAtPath:dest]) {
            ZENPlayFileAtPath(dest, udKey);
            return;
        }
        NSURL *u = [NSURL URLWithString:soundUrl];
        if (u) {
            NSMutableURLRequest *sReq = [NSMutableURLRequest requestWithURL:u];
            [sReq setCachePolicy:NSURLRequestReloadIgnoringLocalCacheData];
            [[ZENSecureSession() dataTaskWithRequest:sReq completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
                NSInteger sc = [r isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)r).statusCode : 200;
                if (sc == 200 && d.length > 64 && !e && [d writeToFile:dest atomically:YES]) {
                    [[NSUserDefaults standardUserDefaults] setObject:soundUrl forKey:udKey];
                    dispatch_async(dispatch_get_main_queue(), ^{ ZENPlayFileAtPath(dest, udKey); });
                } else {
                    dispatch_async(dispatch_get_main_queue(), ^{ ZENPlay(fallbackName); });
                }
            }] resume];
            return;
        }
    }
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    for (NSString *ext in @[@"mp3", @"wav"]) {
        NSString *optCust = [docs stringByAppendingPathComponent:[NSString stringWithFormat:@"jester_sound_opt%ld.%@", (long)opt, ext]];
        if ([[NSFileManager defaultManager] fileExistsAtPath:optCust]) {
            ZENPlayFileAtPath(optCust, [NSString stringWithFormat:@"opt%ld", (long)opt]);
            return;
        }
    }
    ZENPlay(fallbackName);
}
static UIView* ZENGlassView(CGFloat r){
    UIView*v=[UIView new];v.backgroundColor=[UIColor colorWithWhite:1.0 alpha:0.055];v.layer.cornerRadius=r;
    v.layer.masksToBounds=YES;v.layer.borderWidth=1.0;v.layer.borderColor=[ZENTheme hairline].CGColor;return v;
}
static void ZENRedGlow(UIView*v,CGFloat r){
    // Silver soft glow in the new theme (name kept for call-site compatibility).
    v.layer.shadowColor=[ZENTheme silver].CGColor;v.layer.shadowOpacity=.18;
    v.layer.shadowRadius=MIN(r,8.0);v.layer.shadowOffset=CGSizeZero;
}
static void ZENAddTouchAnimation(UIButton *btn) {
    if (!btn) return;
    objc_setAssociatedObject(btn, "ZENTouchAnim", @"1", OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

// ── Online profile (name + avatar): Key → Profile → Device → HWID ──
static NSString *ZENProfileAvatarPath(void) {
    return [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject
            stringByAppendingPathComponent:@"zen_avatar.jpg"];
}
static NSData *ZENProfileAvatarData(void) {
    return [NSData dataWithContentsOfFile:ZENProfileAvatarPath()];
}
static NSString *ZENProfileNameLocal(void) {
    NSString *n = [[NSUserDefaults standardUserDefaults] stringForKey:@"zen_profile_name"];
    return n.length ? n : @"";
}
// Best-effort sync to the signed backend profile endpoint. The pending flag lets
// the main screen retry silently when the device was offline during setup.
static void ZENProfileSyncOnline(NSString *name, NSData *avatarJPEG, void (^completion)(BOOL ok)) {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSString *key = [ud stringForKey:kSavedKey] ?: @"";
    NSString *hwid = ZENGetHWID() ?: @"";
    if (!key.length || !hwid.length) {
        if (completion) completion(NO);
        return;
    }
    NSString *urlStr = [NSString stringWithFormat:@"%@/api/v2/profile", kServerBase];
    NSURL *url = [NSURL URLWithString:urlStr];
    if (!url) { if (completion) completion(NO); return; }
    NSMutableDictionary *body = [NSMutableDictionary dictionary];
    if (name.length) body[@"name"] = name;
    if (avatarJPEG.length) {
        NSString *b64 = [avatarJPEG base64EncodedStringWithOptions:0];
        if (b64.length) body[@"avatar"] = [@"data:image/jpeg;base64," stringByAppendingString:b64];
    }
    NSData *payload = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];
    if (!payload) { if (completion) completion(NO); return; }
    [ud setBool:YES forKey:@"zen_profile_sync_pending"];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    req.cachePolicy = NSURLRequestReloadIgnoringLocalAndRemoteCacheData;
    req.timeoutInterval = 15.0;
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    req.HTTPBody = payload;
    ZENSignRequest(req, hwid);
    [[ZENSecureSession() dataTaskWithRequest:req completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
        NSInteger code = [r isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)r).statusCode : 0;
        BOOL ok = (!e && code >= 200 && code < 300);
        if (ok) {
            [[NSUserDefaults standardUserDefaults] setBool:NO forKey:@"zen_profile_sync_pending"];
            [[NSUserDefaults standardUserDefaults] synchronize];
        }
        if (completion) dispatch_async(dispatch_get_main_queue(), ^{ completion(ok); });
    }] resume];
}
static UIImage *ZENResizedAvatar(UIImage *img, CGFloat maxSide) {
    if (!img) return nil;
    CGSize s = img.size;
    CGFloat longest = MAX(s.width, s.height);
    if (longest <= maxSide || longest <= 0) return img;
    CGFloat scale = maxSide / longest;
    CGSize target = CGSizeMake(floor(s.width * scale), floor(s.height * scale));
    UIGraphicsBeginImageContextWithOptions(target, NO, 1.0);
    [img drawInRect:CGRectMake(0, 0, target.width, target.height)];
    UIImage *out = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    return out ?: img;
}

static BOOL ZENBlobSwapReady = NO;

static BOOL ZENEnsureDirGranted(NSString *dir) {
    if (!dir.length || [dir isEqualToString:@"/"]) return NO;
    NSFileManager *fm = NSFileManager.defaultManager;
    if (ZENBlobSwapReady) {
        return [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil] || [fm fileExistsAtPath:dir];
    }
    if ([fm fileExistsAtPath:dir]) {
        if (FFWorseQuerySupported()) FFWorseQueryGrantPath(dir, NO);
        return YES;
    }
    NSString *parent = [dir stringByDeletingLastPathComponent];
    if (parent.length > 1 && ![parent isEqualToString:@"/private/var/mobile/Containers/Data/Application"]) {
        ZENEnsureDirGranted(parent);
    }
    if (FFWorseQuerySupported()) {
        FFWorseQueryGrantPath(dir, YES);
    }
    BOOL ok = [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    if (FFWorseQuerySupported()) {
        if (![fm fileExistsAtPath:dir]) {
            ok = wq_create_dir(dir, nil);
        }
        FFWorseQueryGrantPath(dir, NO);
    }
    return ok || [fm fileExistsAtPath:dir];
}

static NSString *ZENContainerTagForPath(NSString *path) {
    NSRange r = [path rangeOfString:@"/Containers/Data/Application/"];
    if (r.location != NSNotFound) {
        NSString *rest = [path substringFromIndex:NSMaxRange(r)];
        NSString *uuid = rest.pathComponents.firstObject;
        if (uuid.length >= 4) return [uuid substringToIndex:4];
    }
    return @"????";
}

static BOOL ZENShowDiagnosticIfNeeded(UIViewController *host, NSString *message) {
    if (!host || !message.length) return NO;
    if ([message rangeOfString:@"Siri Shortcut Identity Mismatch" options:NSCaseInsensitiveSearch].location == NSNotFound &&
        [message rangeOfString:@"Siri Shortcuts identity mismatch" options:NSCaseInsensitiveSearch].location == NSNotFound) {
        return NO;
    }

    // Keep the complete diagnostic readable and make the signing application ID
    // directly copyable. This is diagnostic-only; it does not alter signing data.
    NSString *body = message;
    NSString *signingID = nil;
    NSRange sidRange = [body rangeOfString:@"Signing Application ID:" options:NSCaseInsensitiveSearch];
    if (sidRange.location != NSNotFound) {
        NSString *tail = [body substringFromIndex:NSMaxRange(sidRange)];
        NSRange lineEnd = [tail rangeOfString:@"\n"];
        NSString *candidate = (lineEnd.location == NSNotFound) ? tail : [tail substringToIndex:lineEnd.location];
        candidate = [candidate stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (candidate.length) signingID = candidate;
    }

    if (!signingID.length) {
        // Some older diagnostics may put the identity after "Signing ID:".
        NSRange legacyRange = [body rangeOfString:@"Signing ID:" options:NSCaseInsensitiveSearch];
        if (legacyRange.location != NSNotFound) {
            NSString *tail = [body substringFromIndex:NSMaxRange(legacyRange)];
            NSRange lineEnd = [tail rangeOfString:@"\n"];
            NSString *candidate = (lineEnd.location == NSNotFound) ? tail : [tail substringToIndex:lineEnd.location];
            candidate = [candidate stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            if (candidate.length) signingID = candidate;
        }
    }

    if (!signingID.length) {
        body = [NSString stringWithFormat:@"Siri Shortcut Identity Mismatch\n\n%@\n\nAction:\nCopy the Signing Application ID shown above and use it only as a diagnostic reference when checking the app's signing configuration.", body];
    }

    dispatch_async(dispatch_get_main_queue(), ^{
        UIViewController *presenter = host;
        while (presenter.presentedViewController) presenter = presenter.presentedViewController;

        UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Siri Shortcut Identity Mismatch"
                                                                       message:body
                                                                preferredStyle:UIAlertControllerStyleAlert];

        if (signingID.length) {
            [alert addAction:[UIAlertAction actionWithTitle:@"Copy Signing ID"
                                                       style:UIAlertActionStyleDefault
                                                     handler:^(UIAlertAction *action) {
                [UIPasteboard generalPasteboard].string = signingID;
            }]];
        }
        [alert addAction:[UIAlertAction actionWithTitle:@"OK"
                                                   style:UIAlertActionStyleCancel
                                                 handler:nil]];
        [presenter presentViewController:alert animated:YES completion:nil];
    });
    return YES;
}

static BOOL ZENEnsureBlobSwapAccess(void) {
    @synchronized ([NSFileManager class]) {
        if (ZENBlobSwapReady) return YES;
        const char *apps = "/private/var/mobile/Containers/Data/Application";
        if (access(apps, R_OK) == 0 || bs_grant_ok(apps)) {
            ZENBlobSwapReady = YES;
            return YES;
        }
        return NO;
    }
}

@interface ZENCarrierPickerHelper : NSObject <UIDocumentPickerDelegate>
@property (nonatomic, weak) UIViewController *hostVC;
@property (nonatomic, assign) BOOL active;
@end

@implementation ZENCarrierPickerHelper
+ (instancetype)shared {
    static ZENCarrierPickerHelper *h;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ h = [ZENCarrierPickerHelper new]; });
    return h;
}
- (void)presentFrom:(UIViewController *)vc {
    if (!vc || self.active) return;
    self.active = YES;
    self.hostVC = vc;
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"iCloud Drive Permission"
                                                              message:@"iCloud Drive ke liye neeche se koi bhi option chuno (ek baar)."
                                                       preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:@"Pick Any iCloud File (1-Tap)" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
        UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[UTTypeItem] asCopy:NO];
        picker.delegate = self;
        picker.allowsMultipleSelection = NO;
        [vc presentViewController:picker animated:YES completion:nil];
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"Save Carrier File to iCloud" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
        NSString *tmpPath = [NSTemporaryDirectory() stringByAppendingPathComponent:@"jester_carrier.txt"];
        [@"jester" writeToFile:tmpPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
        NSURL *tmpURL = [NSURL fileURLWithPath:tmpPath];
        UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc] initForExportingURLs:@[tmpURL] asCopy:YES];
        picker.delegate = self;
        [vc presentViewController:picker animated:YES completion:nil];
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:^(UIAlertAction *a) {
        self.active = NO;
    }]];
    [vc presentViewController:ac animated:YES completion:nil];
}
- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
    self.active = NO;
}
- (void)handlePickedURL:(NSURL *)url fromHost:(UIViewController *)host {
    NSString *err = nil;
    BOOL saved = url ? bs_save_carrier_url(url, &err) : NO;
    if (!url && !err.length) err = @"No URL returned by picker";
    if (saved) {
        ZENBlobSwapReady = NO;
    }
    void (^presentWhenReady)(int) = nil;
    __block void (^weakPresent)(int);
    weakPresent = ^(int attempt) {
        if (!host) return;
        if (host.presentedViewController && attempt < 10) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.15 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                weakPresent(attempt + 1);
            });
            return;
        }
        void (^doShow)(void) = ^{
            if (saved) {
                UIAlertController *ok = [UIAlertController alertControllerWithTitle:@"Carrier Saved"
                                                                          message:@"Ab slot dubara ON karo."
                                                                   preferredStyle:UIAlertControllerStyleAlert];
                [ok addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
                [host presentViewController:ok animated:YES completion:nil];
            } else {
                NSString *msg = [NSString stringWithFormat:@"iCloud Drive ke andar ka folder select karo (On My iPhone nahi).\n%@", err ?: @""];
                UIAlertController *fail = [UIAlertController alertControllerWithTitle:@"Carrier Failed"
                                                                            message:msg
                                                                     preferredStyle:UIAlertControllerStyleAlert];
                [fail addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
                [host presentViewController:fail animated:YES completion:nil];
            }
        };
        if (host.presentedViewController) {
            [host dismissViewControllerAnimated:NO completion:doShow];
        } else {
            doShow();
        }
    };
    presentWhenReady = weakPresent;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.35 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        presentWhenReady(0);
    });
}
- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    self.active = NO;
    UIViewController *host = self.hostVC ?: controller.presentingViewController;
    [self handlePickedURL:urls.firstObject fromHost:host];
}
- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentAtURL:(NSURL *)url {
    self.active = NO;
    UIViewController *host = self.hostVC ?: controller.presentingViewController;
    [self handlePickedURL:url fromHost:host];
}
@end

static void ZENMaybePromptCarrierPicker(UIViewController *vc, NSString *errMsg) {
    if (!vc || ![errMsg containsString:@"no carrier"]) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        [[ZENCarrierPickerHelper shared] presentFrom:vc];
    });
}

static BOOL ZENWriteDataToTarget(NSString *dest, NSData *data, NSString **diagOut, NSString **errOut) {
    if (!dest.length || !data) return NO;
    NSString *dir = [dest stringByDeletingLastPathComponent];
    NSFileManager *fm = NSFileManager.defaultManager;
    [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    ZENEnsureDirGranted(dir);
    struct stat stBefore;
    int existed = (lstat(dest.fileSystemRepresentation, &stBefore) == 0) ? 1 : 0;
    NSString *tag = ZENContainerTagForPath(dest);

    if (ZENEnsureBlobSwapAccess()) {
        NSError *bsErr = nil;
        if ([data writeToFile:dest options:0 error:&bsErr]) {
            if (diagOut) *diagOut = [NSString stringWithFormat:@"bs_w ex=%d %luB %@", existed, (unsigned long)data.length, tag];
            return YES;
        }
        [fm removeItemAtPath:dest error:nil];
        bsErr = nil;
        if ([data writeToFile:dest options:0 error:&bsErr]) {
            if (diagOut) *diagOut = [NSString stringWithFormat:@"bs_r ex=%d %luB %@", existed, (unsigned long)data.length, tag];
            return YES;
        }
        FILE *fp = fopen(dest.fileSystemRepresentation, "wb");
        if (fp) {
            size_t w = fwrite(data.bytes, 1, data.length, fp);
            fclose(fp);
            if (w == data.length) {
                if (diagOut) *diagOut = [NSString stringWithFormat:@"bs_c ex=%d %luB %@", existed, (unsigned long)data.length, tag];
                return YES;
            }
        }
    }

    if (FFWorseQuerySupported()) {
        NSString *wqErr = nil;
        if (wq_write(dest, data, &wqErr)) {
            if (diagOut) *diagOut = [NSString stringWithFormat:@"wq_w ex=%d %luB %@", existed, (unsigned long)data.length, tag];
            return YES;
        }
        NSString *createErr = nil;
        if (wq_create_file(dest, data, &createErr)) {
            if (diagOut) *diagOut = [NSString stringWithFormat:@"wq_c ex=%d %luB %@", existed, (unsigned long)data.length, tag];
            return YES;
        }
        NSError *writeErr = nil;
        if ([data writeToFile:dest options:0 error:&writeErr]) {
            if (diagOut) *diagOut = [NSString stringWithFormat:@"wt ex=%d %luB %@", existed, (unsigned long)data.length, tag];
            return YES;
        }
        if (errOut) {
            *errOut = createErr.length ? createErr : (wqErr.length ? wqErr : (writeErr.localizedDescription ?: @"Write failed"));
        }
        return NO;
    }

    NSError *writeErr = nil;
    BOOL ok = [data writeToFile:dest options:NSDataWritingAtomic error:&writeErr];
    if (!ok) {
        [NSFileManager.defaultManager removeItemAtPath:dest error:nil];
        writeErr = nil;
        ok = [data writeToFile:dest options:0 error:&writeErr];
    }
    if (ok && diagOut) *diagOut = [NSString stringWithFormat:@"std ex=%d %luB %@", existed, (unsigned long)data.length, tag];
    if (!ok && errOut) {
        *errOut = writeErr.localizedDescription ?: @"Write failed";
    }
    return ok;
}

static NSString *ZENBackupDirForSlot(NSString *mode, NSInteger opt, NSInteger slotId) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *root = [docs stringByAppendingPathComponent:@"ZEN_ORG_BACKUPS"];
    NSString *key = [NSString stringWithFormat:@"%@_opt%ld_slot%ld", mode.length ? mode : @"FFTH", (long)opt, (long)slotId];
    return [root stringByAppendingPathComponent:key];
}

static void ZENBackupOriginalFileIfNeeded(NSString *destPath, NSString *mode, NSInteger opt, NSInteger slotId) {
    if (!destPath.length) return;
    NSString *bakDir = ZENBackupDirForSlot(mode, opt, slotId);
    NSFileManager *fm = NSFileManager.defaultManager;
    [fm createDirectoryAtPath:bakDir withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *manifestPath = [bakDir stringByAppendingPathComponent:@"manifest.plist"];
    NSMutableDictionary *manifest = [[NSMutableDictionary alloc] initWithContentsOfFile:manifestPath];
    if (!manifest) manifest = [NSMutableDictionary dictionary];
    if (manifest[destPath]) return; // Keep true original backup, never overwrite with modded file

    if (FFWorseQuerySupported()) {
        FFWorseQueryGrantPath([destPath stringByDeletingLastPathComponent], NO);
    }
    NSData *origData = nil;
    if (FFWorseQuerySupported()) {
        origData = wq_read(destPath, 128 * 1024 * 1024, nil);
    }
    if (!origData && [fm fileExistsAtPath:destPath]) {
        origData = [NSData dataWithContentsOfFile:destPath];
    }
    if (origData) {
        NSString *bakName = [NSString stringWithFormat:@"bak_%lu.bin", (unsigned long)manifest.count];
        NSString *bakPath = [bakDir stringByAppendingPathComponent:bakName];
        if ([origData writeToFile:bakPath atomically:YES]) {
            manifest[destPath] = @{@"existed": @YES, @"file": bakName};
        }
    } else {
        manifest[destPath] = @{@"existed": @NO};
    }
    [manifest writeToFile:manifestPath atomically:YES];
}

typedef NS_ENUM(NSInteger, ZENRestoreResult) {
    ZENRestoreResultNothing = 0,   // no backup exists -> nothing was applied (trivially OFF)
    ZENRestoreResultRestored,      // every backed-up entry restored; backup removed
    ZENRestoreResultFailed         // at least one entry failed; backup kept for retry
};

static NSString *ZENFindContainerForMode(NSString *gameId, NSString *mode, NSString **debugOut);

static ZENRestoreResult ZENRestoreOriginalFilesForSlot(NSString *mode, NSInteger opt, NSInteger slotId, NSInteger *restoredCountOut) {
    NSString *bakDir = ZENBackupDirForSlot(mode, opt, slotId);
    NSString *manifestPath = [bakDir stringByAppendingPathComponent:@"manifest.plist"];
    NSDictionary *manifest = [NSDictionary dictionaryWithContentsOfFile:manifestPath];
    if (!manifest.count) {
        if (restoredCountOut) *restoredCountOut = 0;
        return ZENRestoreResultNothing;
    }
    NSFileManager *fm = NSFileManager.defaultManager;
    NSInteger count = 0;
    NSInteger failed = 0;
    for (NSString *destPath in manifest) {
        NSDictionary *entry = manifest[destPath];
        if (![entry isKindOfClass:NSDictionary.class]) { failed++; continue; }
        if ([entry[@"existed"] boolValue]) {
            NSString *bakName = entry[@"file"];
            if (![bakName isKindOfClass:NSString.class] || !bakName.length) { failed++; continue; }
            NSString *bakPath = [bakDir stringByAppendingPathComponent:bakName];
            NSData *origData = [NSData dataWithContentsOfFile:bakPath];
            if (!origData) { failed++; continue; }
            BOOL wrote = ZENWriteDataToTarget(destPath, origData, nil, nil);
            if (wrote && FFWorseQuerySupported()) {
                NSData *rb = wq_read(destPath, origData.length + 4096, nil);
                if (!rb || rb.length != origData.length || memcmp(rb.bytes, origData.bytes, origData.length) != 0) wrote = NO;
            }
            if (wrote) count++; else failed++;
        } else {
            BOOL delOk = NO;
            if (FFWorseQuerySupported()) {
                delOk = wq_delete(destPath, nil);
            }
            if (!delOk) {
                delOk = [fm removeItemAtPath:destPath error:nil];
            }
            if (delOk || ![fm fileExistsAtPath:destPath]) count++;
            else failed++;
        }
    }
    if (restoredCountOut) *restoredCountOut = count;
    if (failed == 0 && count > 0) {
        [fm removeItemAtPath:bakDir error:nil];
        return ZENRestoreResultRestored;
    }
    return ZENRestoreResultFailed;
}

// Launch cleanup: restore every leftover patch backup from a previous session so
// a fresh start always begins with clean game files (all switches OFF, nothing re-applied).
static void ZENRestoreAllLeftoverBackups(void) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    if (!docs.length) return;

    // Legacy C++ cleanup folder used by older builds.
    NSString *cppDir = [docs stringByAppendingPathComponent:@"ZEN_BACKUP_CPP"];
    if ([fm fileExistsAtPath:cppDir]) {
        NSArray *names = [fm contentsOfDirectoryAtPath:cppDir error:nil];
        for (NSString *name in names) {
            NSString *src = [cppDir stringByAppendingPathComponent:name];
            NSString *mode = [name hasPrefix:@"MAX_"] ? @"FFMAX" : ([name hasPrefix:@"TH_"] ? @"FFTH" : nil);
            if (!mode.length || name.length <= 4) continue;
            NSString *rel = [name substringFromIndex:4];
            NSString *gid = [mode isEqualToString:@"FFMAX"] ? @"com.dts.freefiremax" : @"com.dts.freefireth";
            NSString *container = ZENFindContainerForMode(gid, mode, nil);
            if (!container.length) continue;
            NSString *dest = [[container stringByAppendingPathComponent:@"Documents"] stringByAppendingPathComponent:rel];
            if ([fm fileExistsAtPath:dest]) continue; // never overwrite an existing live file
            NSData *data = [NSData dataWithContentsOfFile:src];
            if (data && ZENWriteDataToTarget(dest, data, nil, nil)) {
                [fm removeItemAtPath:src error:nil];
            }
        }
        NSArray *left = [fm contentsOfDirectoryAtPath:cppDir error:nil];
        if (left.count == 0) [fm removeItemAtPath:cppDir error:nil];
    }

    NSString *root = [docs stringByAppendingPathComponent:@"ZEN_ORG_BACKUPS"];
    NSArray *dirs = [fm contentsOfDirectoryAtPath:root error:nil];
    for (NSString *name in dirs) {
        NSArray<NSString *> *parts = [name componentsSeparatedByString:@"_opt"];
        if (parts.count != 2) continue;
        NSString *mode = parts[0];
        NSArray<NSString *> *tail = [parts[1] componentsSeparatedByString:@"_slot"];
        if (tail.count != 2) continue;
        NSInteger opt = tail[0].integerValue;
        NSInteger slotId = tail[1].integerValue;
        if (opt <= 0 || slotId <= 0) continue;
        NSString *dirPath = [root stringByAppendingPathComponent:name];
        BOOL isDir = NO;
        if (![fm fileExistsAtPath:dirPath isDirectory:&isDir] || !isDir) continue;
        ZENRestoreOriginalFilesForSlot(mode, opt, slotId, NULL);
    }
    NSArray *leftDirs = [fm contentsOfDirectoryAtPath:root error:nil];
    if (leftDirs.count == 0) [fm removeItemAtPath:root error:nil];
}

// Serial queue for every file mutation (boot cleanup, apply writes, restores) so a
// launch cleanup can never race a brand-new apply.
static dispatch_queue_t ZENFileOpQueue(void) {
    static dispatch_queue_t q = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ q = dispatch_queue_create("site.shafay.zen.fileops", DISPATCH_QUEUE_SERIAL); });
    return q;
}

static void ZENBeginBootRestoreCleanup(void) {
    dispatch_async(ZENFileOpQueue(), ^{
        ZENRestoreAllLeftoverBackups();
    });
}

static BOOL ZENExtractZipFileWithBackup(NSString *zipPath, NSString *destDir, NSString *mode, NSInteger opt, NSInteger slotId) {
    NSData *data = [NSData dataWithContentsOfFile:zipPath];
    if (!data || data.length < 22) return NO;
    ZENEnsureDirGranted(destDir);
    
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    NSUInteger len = data.length;
    
    // Find End of Central Directory (EOCD) signature 0x06054b50
    NSUInteger eocdPos = 0;
    for (NSInteger i = (NSInteger)len - 22; i >= 0; i--) {
        if (bytes[i] == 0x50 && bytes[i+1] == 0x4b && bytes[i+2] == 0x05 && bytes[i+3] == 0x06) {
            eocdPos = (NSUInteger)i;
            break;
        }
    }
    if (eocdPos == 0) return NO;
    
    uint16_t entriesCount = bytes[eocdPos + 10] | (bytes[eocdPos + 11] << 8);
    uint32_t cdOffset = bytes[eocdPos + 16] | (bytes[eocdPos + 17] << 8) | (bytes[eocdPos + 18] << 16) | (bytes[eocdPos + 19] << 24);
    
    NSUInteger curr = cdOffset;
    BOOL extractedAny = NO;
    BOOL failedAny = NO;
    for (uint16_t idx = 0; idx < entriesCount; idx++) {
        if (curr + 46 > len) break;
        if (bytes[curr] != 0x50 || bytes[curr+1] != 0x4b || bytes[curr+2] != 0x01 || bytes[curr+3] != 0x02) break;
        
        uint16_t compMethod = bytes[curr + 10] | (bytes[curr + 11] << 8);
        uint32_t compSize = bytes[curr + 20] | (bytes[curr + 21] << 8) | (bytes[curr + 22] << 16) | (bytes[curr + 23] << 24);
        uint32_t uncompSize = bytes[curr + 24] | (bytes[curr + 25] << 8) | (bytes[curr + 26] << 16) | (bytes[curr + 27] << 24);
        uint16_t nameLen = bytes[curr + 28] | (bytes[curr + 29] << 8);
        uint16_t extraLen = bytes[curr + 30] | (bytes[curr + 31] << 8);
        uint16_t commentLen = bytes[curr + 32] | (bytes[curr + 33] << 8);
        uint32_t localHeaderOffset = bytes[curr + 42] | (bytes[curr + 43] << 8) | (bytes[curr + 44] << 16) | (bytes[curr + 45] << 24);
        
        if (curr + 46 + nameLen > len) break;
        NSString *fileName = [[NSString alloc] initWithBytes:&bytes[curr + 46] length:nameLen encoding:NSUTF8StringEncoding];
        if (!fileName) fileName = [[NSString alloc] initWithBytes:&bytes[curr + 46] length:nameLen encoding:NSASCIIStringEncoding];
        
        curr += 46 + nameLen + extraLen + commentLen;
        
        if (!fileName.length || [fileName hasSuffix:@"/"] || [fileName containsString:@"__MACOSX"]) continue;
        
        // Locate local file header
        NSUInteger locHeader = localHeaderOffset;
        if (locHeader + 30 > len) continue;
        if (bytes[locHeader] != 0x50 || bytes[locHeader+1] != 0x4b || bytes[locHeader+2] != 0x03 || bytes[locHeader+3] != 0x04) continue;
        
        uint16_t locNameLen = bytes[locHeader + 26] | (bytes[locHeader + 27] << 8);
        uint16_t locExtraLen = bytes[locHeader + 28] | (bytes[locHeader + 29] << 8);
        NSUInteger fileDataPos = locHeader + 30 + locNameLen + locExtraLen;
        
        if (fileDataPos + compSize > len) continue;
        
        NSData *extractedData = nil;
        if (compMethod == 0) {
            extractedData = [NSData dataWithBytes:&bytes[fileDataPos] length:compSize];
        } else if (compMethod == 8) {
            NSMutableData *decomp = [NSMutableData dataWithLength:uncompSize];
            z_stream strm;
            memset(&strm, 0, sizeof(strm));
            strm.next_in = (Bytef *)&bytes[fileDataPos];
            strm.avail_in = (uInt)compSize;
            strm.next_out = (Bytef *)decomp.mutableBytes;
            strm.avail_out = (uInt)uncompSize;
            
            if (inflateInit2(&strm, -MAX_WBITS) == Z_OK) {
                int ret = inflate(&strm, Z_FINISH);
                inflateEnd(&strm);
                if (ret == Z_STREAM_END || ret == Z_OK) {
                    extractedData = decomp;
                }
            }
        }
        
        if (extractedData && extractedData.length > 0) {
            NSString *cleanName = fileName.lastPathComponent;
            NSString *outFilePath = [destDir stringByAppendingPathComponent:cleanName];
            if (slotId > 0) ZENBackupOriginalFileIfNeeded(outFilePath, mode, opt, slotId);
            BOOL wOk = ZENWriteDataToTarget(outFilePath, extractedData, nil, nil);
            if (wOk && FFWorseQuerySupported()) {
                NSData *rb = wq_read(outFilePath, extractedData.length + 4096, nil);
                if (!rb || ![rb isEqualToData:extractedData]) {
                    wq_delete(outFilePath, nil);
                    wOk = wq_create_file(outFilePath, extractedData, nil);
                }
            }
            if (wOk) {
                extractedAny = YES;
            } else {
                failedAny = YES;
            }
        } else if (!extractedData && (compSize > 0 || uncompSize > 0)) {
            // Unsupported compression / corrupt entry with real payload.
            failedAny = YES;
        }
    }
    return extractedAny && !failedAny;
}

static BOOL ZENExtractZipFile(NSString *zipPath, NSString *destDir) {
    return ZENExtractZipFileWithBackup(zipPath, destDir, nil, 0, 0);
}

@interface ZENSlot : NSObject
@property NSInteger slotId;
@property NSString *v2Id;
@property NSString *name,*desc,*fileUrl,*fileName,*imageUrl,*soundUrl,*tier;
@property NSString *ffthPath,*ffmaxPath,*subPath,*directPath;
@property BOOL locked;
@end
@implementation ZENSlot @end

@interface ZENConfig : NSObject
@property NSString *version,*telegram,*appName;
@property NSString *opt1Name,*opt2Name,*opt3Name,*opt4Name,*opt5Name;
@property NSString *opt1Note,*opt2Note;
@property NSDictionary<NSString*,NSString*> *soundUrls;
@property NSString *rm1Name,*rm2Name,*rm1ffth,*rm1ffmax,*rm2ffth,*rm2ffmax;
@property NSArray<ZENSlot*>*opt1,*opt2,*opt3,*opt4,*opt5;
@property BOOL maintenance, deviceBanned, channelGateEnabled;
@property NSString *notice;
@property NSArray<NSDictionary*> *notifications;
@property NSString *maintMsg;
@property NSString *officialChannel;
@property BOOL opt1Locked, opt2Locked, opt3Locked, opt4Locked, opt5Locked;
+(void)fetch:(void(^)(ZENConfig*,NSError*))cb;
@end
@implementation ZENConfig
+(ZENSlot*)slotFrom:(NSDictionary*)d{
    ZENSlot*s=[ZENSlot new];
    s.slotId=[d[@"id"]integerValue];
    s.name=d[@"name"]?:@"Slot";s.desc=d[@"description"]?:@"";
    
    NSString *rawFileUrl = d[@"fileUrl"]?:@"";
    if (rawFileUrl.length > 0) {
        rawFileUrl = [rawFileUrl stringByReplacingOccurrencesOfString:@"http://YOUR_SERVER_IP:YOUR_PORT" withString:kServerBase];
        rawFileUrl = [rawFileUrl stringByReplacingOccurrencesOfString:@"http://YOUR_SERVER_IP:YOUR_PORT" withString:kServerBase];
        rawFileUrl = [rawFileUrl stringByReplacingOccurrencesOfString:@"http://YOUR_SERVER_IP" withString:kServerBase];
    }
    s.fileUrl = rawFileUrl;
    s.fileName=d[@"fileName"]?:@"file";
    
    NSString *rawImgUrl = d[@"imageUrl"]?:@"";
    if (rawImgUrl.length > 0) {
        rawImgUrl = [rawImgUrl stringByReplacingOccurrencesOfString:@"http://YOUR_SERVER_IP:YOUR_PORT" withString:kServerBase];
        rawImgUrl = [rawImgUrl stringByReplacingOccurrencesOfString:@"http://YOUR_SERVER_IP:YOUR_PORT" withString:kServerBase];
        rawImgUrl = [rawImgUrl stringByReplacingOccurrencesOfString:@"http://YOUR_SERVER_IP" withString:kServerBase];
    }
    s.imageUrl = rawImgUrl;
    s.soundUrl = ZENNormalizeServerURL([d[@"soundUrl"] isKindOfClass:NSString.class] ? (NSString *)d[@"soundUrl"] : @"");
    
    s.ffthPath=d[@"ffthPath"]?:@"";s.ffmaxPath=d[@"ffmaxPath"]?:@"";
    s.subPath=d[@"subPath"]?:@"";s.directPath=d[@"directPath"]?:@"";
    s.tier=[d[@"tier"] isKindOfClass:NSString.class] ? [d[@"tier"] lowercaseString] : ([d[@"access"] isKindOfClass:NSString.class] ? [d[@"access"] lowercaseString] : @"user");
    s.locked=[d[@"locked"]boolValue];
    return s;
}
+(void)fetch:(void(^)(ZENConfig*,NSError*))cb{
    NSString *tsUrl = [NSString stringWithFormat:@"%@?device=%@&t=%ld", kCfgURL, ZENGetHWID(), (long)[[NSDate date] timeIntervalSince1970]];
    NSMutableURLRequest*req=[NSMutableURLRequest requestWithURL:[NSURL URLWithString:tsUrl]];
    [req setCachePolicy:NSURLRequestReloadIgnoringLocalAndRemoteCacheData];
    [req setValue:@"no-cache, no-store, must-revalidate" forHTTPHeaderField:@"Cache-Control"];
    [req setValue:@"no-cache" forHTTPHeaderField:@"Pragma"];
    ZENSignRequest(req, ZENGetHWID());
    [[ZENSecureSession()dataTaskWithRequest:req completionHandler:^(NSData*d,NSURLResponse*r,NSError*e){
        if(!d||e){dispatch_async(dispatch_get_main_queue(),^{cb(nil,e);});return;}
        NSDictionary*j=[NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
        if(!j){dispatch_async(dispatch_get_main_queue(),^{cb(nil,nil);});return;}
        ZENConfig*c=[ZENConfig new];
        c.version=j[@"version"]?:@"1.0";c.telegram=j[@"telegram"]?:@"";
        NSString *rawApp = [j[@"appName"] isKindOfClass:NSString.class] ? j[@"appName"] : @"";
        c.appName = (rawApp.length > 0 && ![rawApp.uppercaseString containsString:@"ZEN EXTERNAL"]) ? rawApp : @"ZEN";
        c.opt1Name=j[@"option1Name"]?:@"OPTION 1";
        c.opt2Name=j[@"option2Name"]?:@"LOCATION";
        c.opt3Name=j[@"option3Name"]?:@"OPTION 3";
        c.opt4Name=j[@"option4Name"]?:@"OPTION 4";
        c.opt5Name=j[@"option5Name"]?:@"EXTRA";
                c.maintenance=[j[@"maintenance"]boolValue];
        c.deviceBanned=[j[@"deviceBanned"]boolValue];
        c.notice=[j[@"notice"] isKindOfClass:NSString.class] ? j[@"notice"] : @"";
        c.notifications=[j[@"notifications"] isKindOfClass:NSArray.class] ? j[@"notifications"] : @[];
        c.maintMsg=j[@"maintenanceMessage"]?:j[@"message"]?:@"ipa is on maintenance wait for fix";
        c.officialChannel = @"https://YOUR_CHANNEL_LINK";
        c.channelGateEnabled = [j[@"channelGateEnabled"] boolValue];
        c.opt1Locked=[j[@"option1Locked"]boolValue];
        c.opt2Locked=[j[@"option2Locked"]boolValue];
        c.opt3Locked=[j[@"option3Locked"]boolValue];
        c.opt4Locked=[j[@"option4Locked"]boolValue];
        c.opt5Locked=[j[@"option5Locked"]boolValue];
        c.opt1Note=[j[@"option1Note"] isKindOfClass:NSString.class] ? j[@"option1Note"] : @"";
        c.opt2Note=[j[@"option2Note"] isKindOfClass:NSString.class] ? j[@"option2Note"] : @"";
        c.soundUrls=[j[@"sounds"] isKindOfClass:NSDictionary.class] ? j[@"sounds"] : @{};
        NSMutableDictionary *normalizedSounds=[NSMutableDictionary dictionary];
        [c.soundUrls enumerateKeysAndObjectsUsingBlock:^(id k,id v,BOOL *stop){ if([v isKindOfClass:NSString.class]) normalizedSounds[k]=ZENNormalizeServerURL((NSString *)v); }];
        c.soundUrls=normalizedSounds;
        NSDictionary*r1=j[@"remove1"]?:@{};NSDictionary*r2=j[@"remove2"]?:@{};
        c.rm1Name=r1[@"name"]?:j[@"remove1Name"]?:@"RESTORE 1";
        c.rm2Name=r2[@"name"]?:j[@"remove2Name"]?:@"RESTORE 2";
        c.rm1ffth=r1[@"ffthPath"]?:@"";c.rm1ffmax=r1[@"ffmaxPath"]?:@"";
        c.rm2ffth=r2[@"ffthPath"]?:@"";c.rm2ffmax=r2[@"ffmaxPath"]?:@"";
        NSMutableArray*o1=[NSMutableArray array],*o2=[NSMutableArray array],*o3=[NSMutableArray array],*o4=[NSMutableArray array],*o5=[NSMutableArray array];
        for(NSDictionary*dd in j[@"option1Slots"]?:@[])[o1 addObject:[self slotFrom:dd]];
        for(NSDictionary*dd in j[@"option2Slots"]?:@[])[o2 addObject:[self slotFrom:dd]];
        for(NSDictionary*dd in j[@"option3Slots"]?:@[])[o3 addObject:[self slotFrom:dd]];
        for(NSDictionary*dd in j[@"option4Slots"]?:@[])[o4 addObject:[self slotFrom:dd]];
        for(NSDictionary*dd in j[@"option5Slots"]?:@[])[o5 addObject:[self slotFrom:dd]];
        c.opt1=o1;c.opt2=o2;c.opt3=o3;c.opt4=o4;c.opt5=o5;
        dispatch_async(dispatch_get_main_queue(),^{cb(c,nil);});
    }]resume];
}
@end

static void ZENSyncRemoteMedia(ZENConfig *c) {
    if (!c) return;
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    [[NSFileManager defaultManager] removeItemAtPath:[docs stringByAppendingPathComponent:@"jester_custom_bg.mp4"] error:nil];
    [[NSUserDefaults standardUserDefaults] removeObjectForKey:@"jester_bg_url"];
    for (NSString *k in c.soundUrls) {
        NSString *uStr = c.soundUrls[k];
        if (![uStr isKindOfClass:NSString.class] || !uStr.length) continue;
        NSString *udKey = [@"jester_snd_" stringByAppendingString:k];
        NSString *prev = [[NSUserDefaults standardUserDefaults] stringForKey:udKey] ?: @"";
        NSString *ext = [uStr.lowercaseString containsString:@".mp3"] ? @"mp3" : @"wav";
        NSString *dest = [docs stringByAppendingPathComponent:[NSString stringWithFormat:@"jester_sound_%@.%@", k, ext]];
        if ([prev isEqualToString:uStr] && [[NSFileManager defaultManager] fileExistsAtPath:dest]) continue;
        NSURL *u = [NSURL URLWithString:uStr];
        if (!u) continue;
        [[[NSURLSession sharedSession] dataTaskWithURL:u completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
            if (d.length > 64 && !e) {
                NSString *otherExt = [ext isEqualToString:@"mp3"] ? @"wav" : @"mp3";
                NSString *otherPath = [docs stringByAppendingPathComponent:[NSString stringWithFormat:@"jester_sound_%@.%@", k, otherExt]];
                [[NSFileManager defaultManager] removeItemAtPath:otherPath error:nil];
                if ([d writeToFile:dest atomically:YES]) {
                    [[NSUserDefaults standardUserDefaults] setObject:uStr forKey:udKey];
                }
            }
        }] resume];
    }
    NSArray *allGroups = @[@[@1, c.opt1 ?: @[]], @[@3, c.opt3 ?: @[]], @[@4, c.opt4 ?: @[]], @[@5, c.opt5 ?: @[]]];
    for (NSArray *grp in allGroups) {
        NSInteger optN = [grp[0] integerValue];
        for (ZENSlot *sl in (NSArray *)grp[1]) {
            if (!sl.soundUrl.length) continue;
            NSString *ext = [sl.soundUrl.lowercaseString containsString:@".mp3"] ? @"mp3" : @"wav";
            NSString *dest = [docs stringByAppendingPathComponent:[NSString stringWithFormat:@"jester_slot_snd_%ld_%ld.%@", (long)optN, (long)sl.slotId, ext]];
            NSString *udKey = [NSString stringWithFormat:@"jester_slot_snd_url_%ld_%ld", (long)optN, (long)sl.slotId];
            NSString *prev = [[NSUserDefaults standardUserDefaults] stringForKey:udKey] ?: @"";
            if ([prev isEqualToString:sl.soundUrl] && [[NSFileManager defaultManager] fileExistsAtPath:dest]) continue;
            NSURL *su = [NSURL URLWithString:sl.soundUrl];
            if (!su) continue;
            NSMutableURLRequest *sr = [NSMutableURLRequest requestWithURL:su];
            [sr setCachePolicy:NSURLRequestReloadIgnoringLocalCacheData];
            [[ZENSecureSession() dataTaskWithRequest:sr completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
                NSInteger sc = [r isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)r).statusCode : 200;
                if (sc == 200 && d.length > 64 && !e && [d writeToFile:dest atomically:YES]) {
                    [[NSUserDefaults standardUserDefaults] setObject:sl.soundUrl forKey:udKey];
                }
            }] resume];
        }
    }
}

// ── ZENSlotCell ────────────────────────────────────────────────────
static NSCache *ZENIconCache(void) {
    static NSCache *cache = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        cache = [[NSCache alloc] init];
        cache.countLimit = 96;
    });
    return cache;
}

// Loads a dashboard icon into an image view. Supports base64/percent data: URLs
// (uploaded function/game/category icons) and remote http(s) icons with
// cache-busting + local cache bypass + a reuse guard so recycled cells never show
// a stale icon. When the URL is empty or fails the placeholder stays visible.
static void ZENLoadIconIntoImageView(UIImageView *imageView, NSString *rawURL, UIImage *placeholder, UIColor *placeholderTint) {
    if (!imageView) return;
    imageView.image = placeholder;
    imageView.tintColor = placeholderTint;
    NSString *tokenURL = [rawURL isKindOfClass:NSString.class] ? rawURL : @"";
    NSString *token = [NSString stringWithFormat:@"%@|%lu", tokenURL, (unsigned long)tokenURL.hash];
    imageView.accessibilityIdentifier = token;
    NSString *urlStr = [rawURL isKindOfClass:NSString.class] ? [rawURL stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] : @"";
    if (!urlStr.length) return;

    if ([urlStr.lowercaseString hasPrefix:@"data:image/"]) {
        NSRange comma = [urlStr rangeOfString:@","];
        if (comma.location == NSNotFound) return;
        NSString *meta = [[urlStr substringToIndex:comma.location] lowercaseString];
        NSString *payload = [urlStr substringFromIndex:comma.location + 1];
        NSData *bytes = nil;
        if ([meta containsString:@";base64"]) {
            bytes = [[NSData alloc] initWithBase64EncodedString:payload options:NSDataBase64DecodingIgnoreUnknownCharacters];
        } else {
            NSString *decoded = [payload stringByRemovingPercentEncoding];
            bytes = [decoded dataUsingEncoding:NSUTF8StringEncoding];
        }
        UIImage *img = bytes.length ? [UIImage imageWithData:bytes] : nil;
        if (img) {
            imageView.image = img;
            imageView.tintColor = nil;
        }
        return;
    }

    if (![urlStr.lowercaseString hasPrefix:@"http://"] && ![urlStr.lowercaseString hasPrefix:@"https://"]) {
        if ([urlStr hasPrefix:@"/"]) urlStr = [kServerBase stringByAppendingString:urlStr];
        else urlStr = [NSString stringWithFormat:@"%@/%@", kServerBase, urlStr];
    }
    UIImage *cached = [ZENIconCache() objectForKey:urlStr];
    if (cached) {
        imageView.image = cached;
        imageView.tintColor = nil;
        return;
    }
    NSString *fetchURL = urlStr;
    if (![fetchURL containsString:@"zen_v="]) {
        NSString *sep = [fetchURL containsString:@"?"] ? @"&" : @"?";
        fetchURL = [fetchURL stringByAppendingFormat:@"%@zen_v=%ld", sep, (long)[[NSDate date] timeIntervalSince1970]];
    }
    NSURL *u = [NSURL URLWithString:fetchURL];
    if (!u) return;
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:u];
    [req setCachePolicy:NSURLRequestReloadIgnoringLocalAndRemoteCacheData];
    req.timeoutInterval = 15.0;
    [req setValue:@"no-cache, no-store, must-revalidate" forHTTPHeaderField:@"Cache-Control"];
    [req setValue:@"no-cache" forHTTPHeaderField:@"Pragma"];
    NSString *authKey = [[NSUserDefaults standardUserDefaults] stringForKey:kSavedKey] ?: @"";
    if (authKey.length) [req setValue:authKey forHTTPHeaderField:@"X-Auth-Key"];
    [req setValue:ZENGetHWID() forHTTPHeaderField:@"X-HWID"];
    [req setValue:@"ZENInjectorApp/3.4" forHTTPHeaderField:@"User-Agent"];
    NSString *guardToken = token;
    [[ZENSecureSession() dataTaskWithRequest:req completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
        if (!d.length || e) return;
        NSInteger status = [r isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)r).statusCode : 200;
        if (status < 200 || status >= 300) return;
        UIImage *img = [UIImage imageWithData:d];
        if (!img) return;
        [ZENIconCache() setObject:img forKey:urlStr];
        dispatch_async(dispatch_get_main_queue(), ^{
            if (![imageView.accessibilityIdentifier isEqualToString:guardToken]) return;
            imageView.image = img;
            imageView.tintColor = nil;
        });
    }] resume];
}

static UIImage* ZENFixOrientation(UIImage* src) {
    if (!src) return nil;
    if (src.imageOrientation == UIImageOrientationUp) return src;
    UIGraphicsBeginImageContextWithOptions(src.size, NO, src.scale);
    [src drawInRect:CGRectMake(0, 0, src.size.width, src.size.height)];
    UIImage *normalized = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    return normalized ?: src;
}

@interface ZENSlotCell : UITableViewCell
-(void)configure:(ZENSlot*)s idx:(NSInteger)idx;
-(void)setStatus:(NSString*)st color:(UIColor*)c;
-(void)setToggleOn:(BOOL)on;
-(void)setBusy:(BOOL)busy;
@property (copy) void(^onToggle)(BOOL);
@property UISwitch*sw;
@property UILabel*statusLbl;
@end
@implementation ZENSlotCell {
    UILabel *_num, *_name, *_desc, *_onOffLbl;
    UIImageView *_aimIcon, *_customIcon;
    UIView *_card, *_accentStrip, *_numBadge;
    BOOL _locked;
    BOOL _busy;
}
-(instancetype)initWithStyle:(UITableViewCellStyle)s reuseIdentifier:(NSString*)r {
    self = [super initWithStyle:s reuseIdentifier:r];
    self.backgroundColor = UIColor.clearColor;
    self.selectionStyle = UITableViewCellSelectionStyleNone;

    _card = [UIView new];
    _card.translatesAutoresizingMaskIntoConstraints = NO;
    _card.layer.cornerRadius = 20;
    _card.layer.masksToBounds = NO;
    [ZENTheme applyGlassCardToView:_card radius:20];
    [self.contentView addSubview:_card];

    _accentStrip = [UIView new];
    _accentStrip.translatesAutoresizingMaskIntoConstraints = NO;
    _accentStrip.layer.cornerRadius = 2;
    _accentStrip.clipsToBounds = YES;
    [_card addSubview:_accentStrip];

    _numBadge = [UIView new];
    _numBadge.translatesAutoresizingMaskIntoConstraints = NO;
    _numBadge.layer.cornerRadius = 11;
    _numBadge.layer.borderWidth = 1.0;
    [_card addSubview:_numBadge];

    _num = [UILabel new];
    _num.translatesAutoresizingMaskIntoConstraints = NO;
    _num.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightBold];
    [_numBadge addSubview:_num];
    _aimIcon = [UIImageView new];
    _aimIcon.translatesAutoresizingMaskIntoConstraints = NO;
    _aimIcon.contentMode = UIViewContentModeScaleAspectFit;
    _aimIcon.image = [UIImage systemImageNamed:@"scope"];
    [_numBadge addSubview:_aimIcon];
    _num.hidden = YES;

    _customIcon = [UIImageView new];
    _customIcon.translatesAutoresizingMaskIntoConstraints = NO;
    _customIcon.contentMode = UIViewContentModeScaleAspectFit;
    _customIcon.clipsToBounds = YES;
    _customIcon.layer.cornerRadius = 9;
    _customIcon.backgroundColor = UIColor.clearColor;
    _customIcon.hidden = YES;
    [_numBadge addSubview:_customIcon];

    _name = [UILabel new];
    _name.translatesAutoresizingMaskIntoConstraints = NO;
    _name.font = [UIFont systemFontOfSize:15 weight:UIFontWeightBold];
    _name.textColor = [ZENTheme silverHi];
    [_card addSubview:_name];
    UIImageView *slotLogo = [UIImageView new];
    slotLogo.translatesAutoresizingMaskIntoConstraints = NO;
    slotLogo.image = ZENLogoImage();
    slotLogo.contentMode = UIViewContentModeScaleAspectFit;
    slotLogo.alpha = .10;
    slotLogo.tag = 7788;
    [_card addSubview:slotLogo];

    _desc = [UILabel new];
    _desc.translatesAutoresizingMaskIntoConstraints = NO;
    _desc.font = [UIFont systemFontOfSize:11 weight:UIFontWeightRegular];
    _desc.textColor = [ZENTheme silverMid];
    [_card addSubview:_desc];

    self.statusLbl = [UILabel new];
    self.statusLbl.translatesAutoresizingMaskIntoConstraints = NO;
    self.statusLbl.font = [UIFont systemFontOfSize:11 weight:UIFontWeightMedium];
    self.statusLbl.textColor = [ZENTheme silverMid];
    self.statusLbl.numberOfLines = 2;
    [_card addSubview:self.statusLbl];

    self.sw = [UISwitch new];
    self.sw.translatesAutoresizingMaskIntoConstraints = NO;
    [ZENTheme styleSwitch:self.sw];
    self.sw.transform = CGAffineTransformMakeScale(1.05, 1.05);
    [self.sw addTarget:self action:@selector(swCh:) forControlEvents:UIControlEventValueChanged];
    [_card addSubview:self.sw];

    _onOffLbl = [UILabel new];
    _onOffLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _onOffLbl.text = @"OFF";
    _onOffLbl.font = [UIFont monospacedSystemFontOfSize:8.5 weight:UIFontWeightBold];
    _onOffLbl.textColor = [ZENTheme silverMute];
    _onOffLbl.textAlignment = NSTextAlignmentCenter;
    [_card addSubview:_onOffLbl];

    [NSLayoutConstraint activateConstraints:@[
        [_card.topAnchor constraintEqualToAnchor:self.contentView.topAnchor constant:6],
        [_card.bottomAnchor constraintEqualToAnchor:self.contentView.bottomAnchor constant:-6],
        [_card.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor constant:2],
        [_card.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor constant:-2],

        [_accentStrip.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:8],
        [_accentStrip.centerYAnchor constraintEqualToAnchor:_card.centerYAnchor],
        [_accentStrip.widthAnchor constraintEqualToConstant:3.5],
        [_accentStrip.heightAnchor constraintEqualToAnchor:_card.heightAnchor multiplier:0.60],

        [_numBadge.leadingAnchor constraintEqualToAnchor:_accentStrip.trailingAnchor constant:11],
        [_numBadge.centerYAnchor constraintEqualToAnchor:_card.centerYAnchor],
        [_numBadge.widthAnchor constraintEqualToConstant:34],
        [_numBadge.heightAnchor constraintEqualToConstant:34],
        [_num.centerXAnchor constraintEqualToAnchor:_numBadge.centerXAnchor],
        [_aimIcon.centerXAnchor constraintEqualToAnchor:_numBadge.centerXAnchor],
        [_aimIcon.centerYAnchor constraintEqualToAnchor:_numBadge.centerYAnchor],
        [_aimIcon.widthAnchor constraintEqualToConstant:22],
        [_aimIcon.heightAnchor constraintEqualToConstant:22],
        [_num.centerYAnchor constraintEqualToAnchor:_numBadge.centerYAnchor],
        [_customIcon.centerXAnchor constraintEqualToAnchor:_numBadge.centerXAnchor],
        [_customIcon.centerYAnchor constraintEqualToAnchor:_numBadge.centerYAnchor],
        [_customIcon.widthAnchor constraintEqualToConstant:38],
        [_customIcon.heightAnchor constraintEqualToConstant:38],

        [_name.leadingAnchor constraintEqualToAnchor:_numBadge.trailingAnchor constant:12],
        [_name.topAnchor constraintEqualToAnchor:_card.topAnchor constant:13],
        [_name.trailingAnchor constraintEqualToAnchor:self.sw.leadingAnchor constant:-10],

        [_desc.leadingAnchor constraintEqualToAnchor:_name.leadingAnchor],
        [slotLogo.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-82],
        [slotLogo.centerYAnchor constraintEqualToAnchor:_card.centerYAnchor],
        [slotLogo.widthAnchor constraintEqualToConstant:74],
        [slotLogo.heightAnchor constraintEqualToConstant:74],
        [_desc.topAnchor constraintEqualToAnchor:_name.bottomAnchor constant:2],
        [_desc.trailingAnchor constraintEqualToAnchor:self.sw.leadingAnchor constant:-10],

        [self.statusLbl.leadingAnchor constraintEqualToAnchor:_name.leadingAnchor],
        [self.statusLbl.topAnchor constraintEqualToAnchor:_desc.bottomAnchor constant:3],
        [self.statusLbl.trailingAnchor constraintEqualToAnchor:self.sw.leadingAnchor constant:-10],
        [self.statusLbl.bottomAnchor constraintEqualToAnchor:_card.bottomAnchor constant:-11],

        [self.sw.centerYAnchor constraintEqualToAnchor:_card.centerYAnchor constant:-7],
        [self.sw.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-12],

        [_onOffLbl.topAnchor constraintEqualToAnchor:self.sw.bottomAnchor constant:-1],
        [_onOffLbl.centerXAnchor constraintEqualToAnchor:self.sw.centerXAnchor],
        [_onOffLbl.widthAnchor constraintEqualToConstant:52],
    ]];
    return self;
}
-(void)configure:(ZENSlot*)s idx:(NSInteger)idx {
    _locked = s.locked;
    _busy = NO;
    _num.text = @"";
    _aimIcon.image = [UIImage systemImageNamed:@"scope"];
    _aimIcon.tintColor = s.locked ? [ZENTheme silverMute] : [ZENTheme silver];
    _num.hidden = YES;
    _numBadge.hidden = NO;

    _name.text = s.name;
    _name.font = [UIFont systemFontOfSize:15.5 weight:UIFontWeightBlack];
    _desc.text = s.desc;
    _desc.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightSemibold];
    _desc.textColor = [ZENTheme silverMid];

    // Function icon from the dashboard (data URL) or remote icon; fallback to scope glyph.
    NSString *iconURL = [s.imageUrl isKindOfClass:NSString.class] ? s.imageUrl : @"";
    _customIcon.image = nil;
    _customIcon.accessibilityIdentifier = nil;
    if (iconURL.length > 0) {
        _customIcon.hidden = NO;
        _aimIcon.hidden = YES;
        UIImage *scopeFallback = [UIImage systemImageNamed:@"scope"];
        ZENLoadIconIntoImageView(_customIcon, iconURL, scopeFallback, s.locked ? [ZENTheme silverMute] : [ZENTheme silver]);
    } else {
        _customIcon.hidden = YES;
        _aimIcon.hidden = NO;
    }

    self.sw.on = NO;
    self.sw.enabled = !s.locked;
    self.sw.alpha = s.locked ? 0.30 : 1.0;
    [ZENTheme styleSwitch:self.sw];
    self.statusLbl.text = s.locked ? @"RESTRICTED" : @"OFF - READY";
    self.statusLbl.font = [UIFont monospacedSystemFontOfSize:9.5 weight:UIFontWeightBold];
    self.statusLbl.textColor = s.locked ? [ZENTheme danger] : [ZENTheme silverMid];

    _accentStrip.hidden = NO;
    [self setToggleOn:NO];

    _card.backgroundColor = UIColor.clearColor;
    _card.layer.borderWidth = 1.0;
    _card.layer.cornerRadius = 20;
    _card.layer.shadowColor = [UIColor blackColor].CGColor;
    _card.layer.shadowRadius = 16;
    _card.layer.shadowOpacity = s.locked ? 0.20 : 0.42;
    _card.layer.shadowOffset = CGSizeMake(0, 8);

    _name.textColor = s.locked ? [ZENTheme silverMute] : [ZENTheme silverHi];
    [self setBusy:NO];
}
-(void)setToggleOn:(BOOL)on {
    self.sw.on = on;
    _onOffLbl.text = on ? @"ON" : (self.sw.enabled ? @"OFF" : @"LOCKED");
    if (on) {
        _onOffLbl.textColor = ZENGreen;
        _accentStrip.backgroundColor = ZENGreen;
        _accentStrip.layer.shadowColor = ZENGreen.CGColor;
        _accentStrip.layer.shadowRadius = 7;
        _accentStrip.layer.shadowOpacity = 0.75;
        _accentStrip.layer.shadowOffset = CGSizeZero;
        _numBadge.backgroundColor = [ZENGreen colorWithAlphaComponent:0.16];
        _numBadge.layer.borderColor = [ZENGreen colorWithAlphaComponent:0.60].CGColor;
        _aimIcon.tintColor = ZENGreen;
        _card.layer.borderColor = [ZENGreen colorWithAlphaComponent:0.45].CGColor;
    } else {
        _onOffLbl.textColor = _locked ? [ZENTheme danger] : [ZENTheme silverMute];
        _accentStrip.backgroundColor = _locked ? [UIColor colorWithWhite:0.45 alpha:0.30] : [ZENTheme silver];
        _accentStrip.layer.shadowColor = (_locked ? UIColor.clearColor : [ZENTheme silver]).CGColor;
        _accentStrip.layer.shadowRadius = 7;
        _accentStrip.layer.shadowOpacity = _locked ? 0.0 : 0.75;
        _accentStrip.layer.shadowOffset = CGSizeZero;
        _numBadge.backgroundColor = _locked ? [UIColor colorWithWhite:1 alpha:0.04] : [UIColor colorWithWhite:1 alpha:0.12];
        _numBadge.layer.borderColor = (_locked ? [ZENTheme hairlineSoft] : [ZENTheme hairlineStrong]).CGColor;
        _aimIcon.tintColor = _locked ? [ZENTheme silverMute] : [ZENTheme silver];
        _card.layer.borderColor = (_locked ? [ZENTheme hairlineSoft] : [ZENTheme hairline]).CGColor;
    }
}
-(void)setBusy:(BOOL)busy {
    _busy = busy;
    self.sw.enabled = !_locked && !busy;
    self.sw.alpha = _locked ? 0.30 : (busy ? 0.55 : 1.0);
    _onOffLbl.alpha = busy ? 0.55 : 1.0;
    if (!busy && !self.sw.isOn) _onOffLbl.text = _locked ? @"LOCKED" : @"OFF";
}
-(void)setStatus:(NSString*)st color:(UIColor*)c {
    self.statusLbl.text = st;
    self.statusLbl.textColor = c ?: [ZENTheme silverMid];
}
-(void)swCh:(UISwitch*)s {
    if (self.onToggle) self.onToggle(s.isOn);
}
@end

@interface ZENPhotoCell : UITableViewCell
-(void)configure:(ZENSlot*)s idx:(NSInteger)idx;
-(void)setStatus:(NSString*)st color:(UIColor*)c;
-(void)setToggleOn:(BOOL)on;
-(void)setBusy:(BOOL)busy;
@property (copy) void(^onToggle)(BOOL);
@property UISwitch*sw;
@property UILabel*statusLbl;
@end
@implementation ZENPhotoCell {
    UILabel *_name, *_desc, *_num, *_onOffLbl;
    UIImageView *_photo;
    UIView *_card;
    BOOL _locked;
    BOOL _busy;
}
-(instancetype)initWithStyle:(UITableViewCellStyle)s reuseIdentifier:(NSString*)r {
    self = [super initWithStyle:s reuseIdentifier:r];
    self.backgroundColor = UIColor.clearColor;
    self.selectionStyle = UITableViewCellSelectionStyleNone;
    _card = [UIView new];
    _card.translatesAutoresizingMaskIntoConstraints = NO;
    [ZENTheme applyGlassCardToView:_card radius:20];
    [self.contentView addSubview:_card];
    _num = [UILabel new];
    _num.translatesAutoresizingMaskIntoConstraints = NO;
    _num.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightBold];
    _num.textColor = [UIColor colorWithWhite:1 alpha:.22];
    [_card addSubview:_num];
    _name = [UILabel new];
    _name.translatesAutoresizingMaskIntoConstraints = NO;
    _name.font = [UIFont systemFontOfSize:15.5 weight:UIFontWeightBlack];
    _name.textColor = [ZENTheme silverHi];
    [_card addSubview:_name];
    _desc = [UILabel new];
    _desc.translatesAutoresizingMaskIntoConstraints = NO;
    _desc.font = [UIFont systemFontOfSize:12 weight:UIFontWeightMedium];
    _desc.textColor = [ZENTheme silverMid];
    [_card addSubview:_desc];
    self.statusLbl = [UILabel new];
    self.statusLbl.translatesAutoresizingMaskIntoConstraints = NO;
    self.statusLbl.font = [UIFont systemFontOfSize:11 weight:UIFontWeightMedium];
    self.statusLbl.textColor = [ZENTheme silverMid];
    [_card addSubview:self.statusLbl];
    self.sw = [UISwitch new];
    self.sw.translatesAutoresizingMaskIntoConstraints = NO;
    [ZENTheme styleSwitch:self.sw];
    self.sw.transform = CGAffineTransformMakeScale(.75, .75);
    [self.sw addTarget:self action:@selector(swCh:) forControlEvents:UIControlEventValueChanged];
    [_card addSubview:self.sw];
    _onOffLbl = [UILabel new];
    _onOffLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _onOffLbl.text = @"OFF";
    _onOffLbl.font = [UIFont monospacedSystemFontOfSize:8.5 weight:UIFontWeightBold];
    _onOffLbl.textColor = [ZENTheme silverMute];
    _onOffLbl.textAlignment = NSTextAlignmentCenter;
    [_card addSubview:_onOffLbl];
    _photo = [UIImageView new];
    _photo.translatesAutoresizingMaskIntoConstraints = NO;
    _photo.contentMode = UIViewContentModeScaleAspectFit;
    _photo.clipsToBounds = YES;
    _photo.layer.cornerRadius = 14;
    _photo.layer.borderWidth = 1;
    _photo.layer.borderColor = [ZENTheme hairlineSoft].CGColor;
    _photo.backgroundColor = [ZENTheme black12];
    [_card addSubview:_photo];
    [NSLayoutConstraint activateConstraints:@[
        [_card.topAnchor constraintEqualToAnchor:self.contentView.topAnchor constant:4],
        [_card.bottomAnchor constraintEqualToAnchor:self.contentView.bottomAnchor constant:-4],
        [_card.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor],
        [_card.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor],
        [_num.topAnchor constraintEqualToAnchor:_card.topAnchor constant:8],
        [_num.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-12],
        [_name.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:14],
        [_name.topAnchor constraintEqualToAnchor:_card.topAnchor constant:12],
        [_name.trailingAnchor constraintEqualToAnchor:self.sw.leadingAnchor constant:-8],
        [_desc.leadingAnchor constraintEqualToAnchor:_name.leadingAnchor],
        [_desc.topAnchor constraintEqualToAnchor:_name.bottomAnchor constant:2],
        [_desc.trailingAnchor constraintEqualToAnchor:self.sw.leadingAnchor constant:-8],
        [self.statusLbl.leadingAnchor constraintEqualToAnchor:_name.leadingAnchor],
        [self.statusLbl.topAnchor constraintEqualToAnchor:_desc.bottomAnchor constant:2],
        [self.statusLbl.trailingAnchor constraintEqualToAnchor:self.sw.leadingAnchor constant:-8],
        [self.sw.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-12],
        [self.sw.topAnchor constraintEqualToAnchor:_card.topAnchor constant:10],
        [_onOffLbl.topAnchor constraintEqualToAnchor:self.sw.bottomAnchor constant:-3],
        [_onOffLbl.centerXAnchor constraintEqualToAnchor:self.sw.centerXAnchor],
        [_onOffLbl.widthAnchor constraintEqualToConstant:52],
        [_photo.topAnchor constraintEqualToAnchor:self.statusLbl.bottomAnchor constant:8],
        [_photo.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:12],
        [_photo.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-12],
        [_photo.heightAnchor constraintEqualToConstant:146],
        [_photo.bottomAnchor constraintEqualToAnchor:_card.bottomAnchor constant:-12],
    ]];
    return self;
}
-(void)configure:(ZENSlot*)s idx:(NSInteger)idx {
    _locked = s.locked;
    _busy = NO;
    _num.text = [NSString stringWithFormat:@"%02ld", (long)(idx + 1)];
    _num.hidden = NO;
    _name.text = [NSString stringWithFormat:@"%02ld. %@", (long)(idx + 1), s.name];
    _desc.text = s.desc;
    self.sw.on = NO;
    self.sw.enabled = !s.locked;
    self.sw.alpha = s.locked ? 0.35 : 1.0;
    self.statusLbl.text = s.locked ? @"Locked" : @"OFF - READY";
    self.statusLbl.textColor = s.locked ? [ZENTheme danger] : [ZENTheme silverMid];
    [self setToggleOn:NO];

    _photo.image = nil;
    _photo.accessibilityIdentifier = nil;
    NSString *imgUrlStr = [s.imageUrl isKindOfClass:NSString.class] ? s.imageUrl : @"";
    if (imgUrlStr.length > 0 && ![imgUrlStr.lowercaseString hasPrefix:@"data:image/"] && ![imgUrlStr.lowercaseString hasPrefix:@"http://"] && ![imgUrlStr.lowercaseString hasPrefix:@"https://"]) {
        if (![imgUrlStr hasPrefix:@"/"]) imgUrlStr = [NSString stringWithFormat:@"%@/%@", kServerBase, imgUrlStr];
        else imgUrlStr = [NSString stringWithFormat:@"%@%@", kServerBase, imgUrlStr];
    }
    // Legacy slots only: fall back to the numeric slot-cover endpoint. v2 function
    // ids are hashed strings and never match the numeric cover route, so skip it.
    if (!imgUrlStr.length && !s.v2Id.length && s.slotId > 0) {
        imgUrlStr = [NSString stringWithFormat:@"%@/slot-cover/3/%ld", kServerBase, (long)s.slotId];
    }
    if (imgUrlStr.length) {
        ZENLoadIconIntoImageView(_photo, imgUrlStr, [UIImage systemImageNamed:@"photo"], [ZENTheme silverMute]);
    }
    [self setBusy:NO];
}
-(void)setToggleOn:(BOOL)on {
    self.sw.on = on;
    _onOffLbl.text = on ? @"ON" : (self.sw.enabled ? @"OFF" : @"LOCKED");
    if (on) {
        _onOffLbl.textColor = ZENGreen;
        _card.layer.borderColor = [ZENGreen colorWithAlphaComponent:0.45].CGColor;
        _photo.layer.borderColor = [ZENGreen colorWithAlphaComponent:0.45].CGColor;
    } else {
        _onOffLbl.textColor = _locked ? [ZENTheme danger] : [ZENTheme silverMute];
        _card.layer.borderColor = (_locked ? [ZENTheme hairlineSoft] : [ZENTheme hairline]).CGColor;
        _photo.layer.borderColor = [ZENTheme hairlineSoft].CGColor;
    }
}
-(void)setBusy:(BOOL)busy {
    _busy = busy;
    self.sw.enabled = !_locked && !busy;
    self.sw.alpha = _locked ? 0.35 : (busy ? 0.55 : 1.0);
    _onOffLbl.alpha = busy ? 0.55 : 1.0;
    if (!busy && !self.sw.isOn) _onOffLbl.text = _locked ? @"LOCKED" : @"OFF";
}
-(void)setStatus:(NSString*)st color:(UIColor*)c {
    self.statusLbl.text = st;
    self.statusLbl.textColor = c ?: [ZENTheme silverMid];
}
-(void)swCh:(UISwitch*)s {
    if (self.onToggle) self.onToggle(s.isOn);
}
@end

static NSCache *ZENGetGIFCache(void) {
    static NSCache *cache = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        cache = [[NSCache alloc] init];
        cache.countLimit = 10;
    });
    return cache;
}

static UIImage *ZENLoadAnimatedGIF(NSString *name) {
    if (!name.length) return nil;
    UIImage *cached = [ZENGetGIFCache() objectForKey:name];
    if (cached) return cached;

    NSData *data = nil;
    NSString *bundlePath = [[NSBundle mainBundle] pathForResource:name ofType:nil];
    if(!bundlePath) bundlePath = [[NSBundle mainBundle] pathForResource:name ofType:@"gif"];
    if(!bundlePath) {
        NSString *clean = [name stringByReplacingOccurrencesOfString:@" " withString:@"_"];
        bundlePath = [[NSBundle mainBundle] pathForResource:clean ofType:nil];
        if(!bundlePath) bundlePath = [[NSBundle mainBundle] pathForResource:clean ofType:@"gif"];
    }
    if(!bundlePath && [name containsString:@"main"]) {
        bundlePath = [[NSBundle mainBundle] pathForResource:@"main_bg" ofType:@"gif"];
        if(!bundlePath) bundlePath = [[NSBundle mainBundle] pathForResource:@"main bg" ofType:@"gif"];
    }
    if(!bundlePath && [name containsString:@"Creative"]) {
        bundlePath = [[NSBundle mainBundle] pathForResource:@"logo" ofType:@"gif"];
        if(!bundlePath) bundlePath = [[NSBundle mainBundle] pathForResource:@"GIF by Chandelier Creative" ofType:@"gif"];
    }
    
    if(bundlePath) {
        data = [NSData dataWithContentsOfFile:bundlePath];
    }
    if(!data) {
        NSString *doc = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *docPath = [doc stringByAppendingPathComponent:name];
        if([[NSFileManager defaultManager] fileExistsAtPath:docPath]) {
            data = [NSData dataWithContentsOfFile:docPath];
        }
    }
    if(!data) return nil;
    
    CGImageSourceRef source = CGImageSourceCreateWithData((__bridge CFDataRef)data, NULL);
    if (!source) return nil;
    
    size_t count = CGImageSourceGetCount(source);
    if (count <= 1) {
        CFRelease(source);
        UIImage *img = [UIImage imageWithData:data];
        if (img) [ZENGetGIFCache() setObject:img forKey:name];
        return img;
    }
    
    NSMutableArray *images = [NSMutableArray arrayWithCapacity:count];
    NSTimeInterval duration = 0.0;
    
    for (size_t i = 0; i < count; i++) {
        CGImageRef image = CGImageSourceCreateImageAtIndex(source, i, NULL);
        if (!image) continue;
        
        [images addObject:[UIImage imageWithCGImage:image scale:[UIScreen mainScreen].scale orientation:UIImageOrientationUp]];
        CGImageRelease(image);
        
        CFDictionaryRef properties = CGImageSourceCopyPropertiesAtIndex(source, i, NULL);
        if (properties) {
            CFDictionaryRef gifProperties = CFDictionaryGetValue(properties, kCGImagePropertyGIFDictionary);
            if (gifProperties) {
                NSNumber *delayTime = CFDictionaryGetValue(gifProperties, kCGImagePropertyGIFUnclampedDelayTime);
                if (!delayTime || [delayTime floatValue] <= 0) {
                    delayTime = CFDictionaryGetValue(gifProperties, kCGImagePropertyGIFDelayTime);
                }
                if ([delayTime floatValue] > 0) {
                    duration += [delayTime doubleValue];
                } else {
                    duration += 0.1;
                }
            } else {
                duration += 0.1;
            }
            CFRelease(properties);
        }
    }
    CFRelease(source);
    
    if (duration <= 0.0) duration = (1.0 / 10.0) * count;
    UIImage *anim = [UIImage animatedImageWithImages:images duration:duration];
    if (anim) [ZENGetGIFCache() setObject:anim forKey:name];
    return anim;
}

// ── Code-rendered animated ZEN background ───────────────────────────
@interface ZENAnimatedBackgroundView : UIView
@property(nonatomic,strong) CADisplayLink *displayLink;
@property(nonatomic,strong) NSDate *startDate;
@property(nonatomic,assign) CGFloat logoY;
@property(nonatomic,assign) BOOL repeats;
@end

@implementation ZENAnimatedBackgroundView
- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        // Pure deep-black base with a static premium silver starfield.
        self.backgroundColor = [ZENTheme black05];
        self.opaque = YES;
        self.logoY = 0.5;
        self.repeats = YES;
        self.startDate = [NSDate date];
        ZENStarfieldView *stars = [[ZENStarfieldView alloc] initWithFrame:self.bounds];
        stars.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        stars.tag = 7711;
        [self addSubview:stars];

        // Slow drifting silver stars (cheap CA emitter) so the background
        // actually moves. The Background Effects switch fades this whole view.
        if (!UIAccessibilityIsReduceMotionEnabled()) {
            CAEmitterLayer *em = [CAEmitterLayer layer];
            em.name = @"zen.moving.stars";
            em.emitterShape = kCAEmitterLayerRectangle;
            em.emitterMode = kCAEmitterLayerVolume;
            em.renderMode = kCAEmitterLayerOldestFirst;
            em.emitterPosition = CGPointMake(frame.size.width / 2.0, -8);
            em.emitterSize = CGSizeMake(frame.size.width, 1);

            UIGraphicsImageRenderer *rr = [[UIGraphicsImageRenderer alloc] initWithSize:CGSizeMake(12, 12)];
            UIImage *dot = [rr imageWithActions:^(UIGraphicsImageRendererContext *rc) {
                CGContextRef cc = rc.CGContext;
                CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
                CGGradientRef gg = CGGradientCreateWithColors(cs,
                    (__bridge CFArrayRef)@[(id)[UIColor whiteColor].CGColor,
                                           (id)[UIColor colorWithWhite:1 alpha:0].CGColor], NULL);
                CGContextDrawRadialGradient(cc, gg, CGPointMake(6,6), 0, CGPointMake(6,6), 6, 0);
                CGGradientRelease(gg); CGColorSpaceRelease(cs);
            }];

            CAEmitterCell *cell = [CAEmitterCell emitterCell];
            cell.contents = (__bridge id)dot.CGImage;
            cell.birthRate = 1.4;
            cell.lifetime = 28;
            cell.velocity = 12; cell.velocityRange = 8;
            cell.yAcceleration = 3.0;
            cell.emissionLongitude = (CGFloat)M_PI_2;
            cell.emissionRange = 0.45;
            cell.scale = 0.55; cell.scaleRange = 0.35;
            cell.alphaRange = 0.5;
            cell.alphaSpeed = -0.035;
            cell.color = [ZENTheme silver].CGColor;
            em.emitterCells = @[cell];
            [self.layer addSublayer:em];
        }
    }
    return self;
}
- (void)dealloc { [_displayLink invalidate]; }
- (void)zenTick:(CADisplayLink *)link { (void)link; }
- (void)layoutSubviews {
    [super layoutSubviews];
    ZENStarfieldView *stars = (ZENStarfieldView *)[self viewWithTag:7711];
    if ([stars isKindOfClass:ZENStarfieldView.class]) stars.frame = self.bounds;
    for (CALayer *l in self.layer.sublayers) {
        if ([l isKindOfClass:CAEmitterLayer.class] && [l.name isEqualToString:@"zen.moving.stars"]) {
            CAEmitterLayer *em = (CAEmitterLayer *)l;
            em.frame = self.bounds;
            em.emitterPosition = CGPointMake(self.bounds.size.width / 2.0, -8);
            em.emitterSize = CGSizeMake(self.bounds.size.width, 1);
        }
    }
}
- (void)drawRect:(CGRect)rect {
    // Cheap black fill; the ZENStarfieldView subview renders the silver stars.
    CGContextRef bgc = UIGraphicsGetCurrentContext();
    if (bgc) {
        CGContextSetFillColorWithColor(bgc, [ZENTheme black05].CGColor);
        CGContextFillRect(bgc, rect);
    }
}
@end

static UIImage *ZENLogoImage(void) {
    static UIImage *cached = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        // New black/chrome/silver brand mark (JPEG, bundled in Resources).
        NSString *brandPath = [[NSBundle mainBundle] pathForResource:@"ZenBrandLogo" ofType:@"jpg"];
        if (brandPath.length) cached = [UIImage imageWithContentsOfFile:brandPath];
        if (!cached) cached = [UIImage imageNamed:@"ZenLogo.jpeg"];
    });
    return cached;
}
@interface ZENBackgroundVideoView : UIView
@property(nonatomic,strong) AVQueuePlayer *zenPlayer;
@property(nonatomic,strong) AVPlayerLooper *zenLooper;
@end

@implementation ZENBackgroundVideoView
+ (Class)layerClass { return AVPlayerLayer.class; }
- (AVPlayerLayer *)zenPlayerLayer { return (AVPlayerLayer *)self.layer; }
@end

static NSURL *ZENBackgroundVideoURL(void) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *custom = [docs stringByAppendingPathComponent:@"ZENBackground.mp4"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:custom]) {
        return [NSURL fileURLWithPath:custom];
    }
    NSString *bundle = [[NSBundle mainBundle] pathForResource:@"ZENBackground" ofType:@"mp4"];
    return bundle.length ? [NSURL fileURLWithPath:bundle] : nil;
}

static void ZENAddModernBackground(UIView *view) {
    if (!view) return;

    // Full-screen black base with a looping local video behind every translucent UI layer.
    view.backgroundColor = [ZENTheme black00];

    UIView *oldVideo = [view viewWithTag:7710];
    if (oldVideo) [oldVideo removeFromSuperview];

    ZENBackgroundVideoView *video = [[ZENBackgroundVideoView alloc] initWithFrame:view.bounds];
    video.tag = 7710;
    video.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    video.userInteractionEnabled = NO;
    video.backgroundColor = UIColor.blackColor;
    video.alpha = 0.78;
    [view insertSubview:video atIndex:0];

    NSURL *videoURL = ZENBackgroundVideoURL();
    if (videoURL) {
        AVPlayerItem *item = [AVPlayerItem playerItemWithURL:videoURL];
        video.zenPlayer = [AVQueuePlayer queuePlayerWithItems:@[]];
        video.zenPlayer.muted = YES;
        video.zenPlayer.actionAtItemEnd = AVPlayerActionAtItemEndNone;
        video.zenLooper = [AVPlayerLooper playerLooperWithPlayer:video.zenPlayer templateItem:item];

        AVPlayerLayer *layer = (AVPlayerLayer *)video.layer;
        // Aspect-fill removes letterboxing; the slight scale gives extra crop so
        // top/bottom black bars in the source video do not remain visible.
        layer.videoGravity = AVLayerVideoGravityResizeAspectFill;
        layer.masksToBounds = YES;
        layer.contentsScale = UIScreen.mainScreen.scale;
        video.transform = CGAffineTransformMakeScale(1.08, 1.08);
        [video.zenPlayer play];
    }

    UIView *oldDots = [view viewWithTag:7711];
    if (oldDots) [oldDots removeFromSuperview];

    UIView *dots = [[UIView alloc] initWithFrame:view.bounds];
    dots.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    dots.userInteractionEnabled = NO;
    dots.tag = 7711;

    CGSize sz = view.bounds.size;
    NSArray<NSValue *> *points = @[
        [NSValue valueWithCGPoint:CGPointMake(sz.width*0.10, sz.height*0.16)],
        [NSValue valueWithCGPoint:CGPointMake(sz.width*0.24, sz.height*0.30)],
        [NSValue valueWithCGPoint:CGPointMake(sz.width*0.39, sz.height*0.11)],
        [NSValue valueWithCGPoint:CGPointMake(sz.width*0.55, sz.height*0.24)],
        [NSValue valueWithCGPoint:CGPointMake(sz.width*0.73, sz.height*0.13)],
        [NSValue valueWithCGPoint:CGPointMake(sz.width*0.88, sz.height*0.32)],
        [NSValue valueWithCGPoint:CGPointMake(sz.width*0.17, sz.height*0.58)],
        [NSValue valueWithCGPoint:CGPointMake(sz.width*0.47, sz.height*0.66)],
        [NSValue valueWithCGPoint:CGPointMake(sz.width*0.81, sz.height*0.61)],
        [NSValue valueWithCGPoint:CGPointMake(sz.width*0.92, sz.height*0.82)],
        [NSValue valueWithCGPoint:CGPointMake(sz.width*0.31, sz.height*0.86)],
        [NSValue valueWithCGPoint:CGPointMake(sz.width*0.63, sz.height*0.91)]
    ];
    for (NSValue *v in points) {
        CGPoint p = v.CGPointValue;
        UIView *dot = [[UIView alloc] initWithFrame:CGRectMake(p.x-1.0, p.y-1.0, 2.0, 2.0)];
        dot.backgroundColor = [[ZENTheme silver] colorWithAlphaComponent:0.26];
        dot.layer.cornerRadius = 1.0;
        [dots addSubview:dot];
    }
    [view insertSubview:dots aboveSubview:video];
}
// ── Falling Particle Effect (CAEmitterLayer) ───────────────────────
static void ZENAddFallingParticles(UIView *view) {
    (void)view;
    // Falling stars disabled for the clean ZEN theme.
}

// ── String Obfuscation Macros ─────────────────────────────────────────
#define ZEN_OBFUSCATE_STR(s) [NSString stringWithUTF8String:(const char[]){ \
    (char)s, 0 }]

static void ZENApplyGlowPulse(UIView *view) {
    CABasicAnimation *pulse = [CABasicAnimation animationWithKeyPath:@"shadowOpacity"];
    pulse.duration = 1.2;
    pulse.fromValue = @(0.35);
    pulse.toValue = @(0.85);
    pulse.timingFunction = [CAMediaTimingFunction functionWithName:kCAMediaTimingFunctionEaseInEaseOut];
    pulse.autoreverses = YES;
    pulse.repeatCount = HUGE_VALF;
    [view.layer addAnimation:pulse forKey:@"zen_glow_pulse"];
}

static void ZENApplyModernButton(UIButton *btn) {
    // New theme: shiny silver gradient primary button with black title + glow.
    [ZENTheme applySilverPrimaryButton:btn radius:16];
}

// ── ZENAuthVC — Black / Silver Glass License Onboarding ────────────
@interface ZENAuthVC : UIViewController<UITextFieldDelegate>
@property (copy) void(^onAuth)(void);
@end
@implementation ZENAuthVC{
    UITextField*_f;
    UILabel*_msg;
    UIButton*_btn;
    UIActivityIndicatorView*_sp;
    UIView*_card;
    UIView*_heroRing;
    UIImageView*_heroImg;
    CAShapeLayer *_orbitRing;
    BOOL _busy;
    BOOL _toastShown;
}
-(UIStatusBarStyle)preferredStatusBarStyle{return UIStatusBarStyleLightContent;}
-(void)viewWillDisappear:(BOOL)animated{
    [super viewWillDisappear:animated];
    [_orbitRing removeAllAnimations];
}
-(void)viewDidLoad{
    [super viewDidLoad];
    if (FFKernelExploitSupported()) {
        FFKernelExploitPrepareAsync();
    }
    self.view.backgroundColor = [ZENTheme black05];
    ZENAddModernBackground(self.view);
    dispatch_async(dispatch_get_main_queue(), ^{
        ZENAddFallingParticles(self.view);
    });

    // ── Hero emblem: ZEN mark inside a slow silver orbit ring ──
    _heroRing = [UIView new];
    _heroRing.translatesAutoresizingMaskIntoConstraints = NO;
    _heroRing.backgroundColor = [ZENTheme black00];
    _heroRing.layer.cornerRadius = 30;
    _heroRing.layer.borderWidth = 1.0;
    _heroRing.layer.borderColor = [ZENTheme hairlineStrong].CGColor;
    _heroRing.layer.shadowColor = [ZENTheme silver].CGColor;
    _heroRing.layer.shadowRadius = 22;
    _heroRing.layer.shadowOpacity = 0.35;
    _heroRing.layer.shadowOffset = CGSizeZero;
    [self.view addSubview:_heroRing];

    _heroImg = [UIImageView new];
    _heroImg.translatesAutoresizingMaskIntoConstraints = NO;
    _heroImg.contentMode = UIViewContentModeScaleAspectFill;
    _heroImg.layer.cornerRadius = 24;
    _heroImg.layer.masksToBounds = YES;
    _heroImg.image = ZENLogoImage() ?: [UIImage systemImageNamed:@"lock.shield.fill"];
    _heroImg.tintColor = [ZENTheme silver];
    [_heroRing addSubview:_heroImg];

    UIView *orbitHost = [UIView new];
    orbitHost.translatesAutoresizingMaskIntoConstraints = NO;
    orbitHost.userInteractionEnabled = NO;
    [self.view addSubview:orbitHost];

    UIBezierPath *orbitPath = [UIBezierPath bezierPathWithOvalInRect:CGRectMake(0, 0, 92, 92)];
    _orbitRing = [CAShapeLayer layer];
    _orbitRing.path = orbitPath.CGPath;
    _orbitRing.fillColor = UIColor.clearColor.CGColor;
    _orbitRing.strokeColor = [[ZENTheme silver] colorWithAlphaComponent:0.85].CGColor;
    _orbitRing.lineWidth = 1.5;
    _orbitRing.lineCap = kCALineCapRound;
    _orbitRing.strokeStart = 0.06;
    _orbitRing.strokeEnd = 0.32;
    _orbitRing.frame = CGRectMake(0, 0, 92, 92);
    [orbitHost.layer addSublayer:_orbitRing];
    CABasicAnimation *spin = [CABasicAnimation animationWithKeyPath:@"transform.rotation.z"];
    spin.fromValue = @0;
    spin.toValue = @(M_PI * 2);
    spin.duration = 3.2;
    spin.repeatCount = HUGE_VALF;
    [_orbitRing addAnimation:spin forKey:@"zen_orbit"];

    // ── Header ──
    UILabel *title = [UILabel new];
    title.translatesAutoresizingMaskIntoConstraints = NO;
    title.text = @"ZEN";
    title.font = [UIFont systemFontOfSize:26 weight:UIFontWeightHeavy];
    title.textColor = [ZENTheme silverHi];
    title.textAlignment = NSTextAlignmentCenter;
    [ZENTheme applyGlowToLabel:title color:[ZENTheme silver] radius:10];
    [self.view addSubview:title];

    UILabel *subtitle = [UILabel new];
    subtitle.translatesAutoresizingMaskIntoConstraints = NO;
    subtitle.text = @"Enter your license key to continue";
    subtitle.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightMedium];
    subtitle.textColor = [ZENTheme silverMute];
    subtitle.textAlignment = NSTextAlignmentCenter;
    [self.view addSubview:subtitle];

    // ── Silver glass license card ──
    _card = [UIView new];
    _card.translatesAutoresizingMaskIntoConstraints = NO;
    _card.backgroundColor = [ZENTheme black12];
    _card.layer.cornerRadius = 24;
    _card.layer.borderWidth = 1.0;
    _card.layer.borderColor = [ZENTheme hairlineStrong].CGColor;
    _card.layer.shadowColor = [ZENTheme silver].CGColor;
    _card.layer.shadowOffset = CGSizeMake(0, 12);
    _card.layer.shadowRadius = 22;
    _card.layer.shadowOpacity = 0.22;
    [self.view addSubview:_card];

    UILabel *cap = [UILabel new];
    cap.translatesAutoresizingMaskIntoConstraints = NO;
    cap.text = @"LICENSE KEY";
    cap.font = [UIFont systemFontOfSize:10 weight:UIFontWeightHeavy];
    cap.textColor = [ZENTheme silverMute];
    [_card addSubview:cap];

    UIImageView *lockIc = [UIImageView new];
    lockIc.translatesAutoresizingMaskIntoConstraints = NO;
    lockIc.image = [UIImage systemImageNamed:@"lock.fill"];
    lockIc.tintColor = [ZENTheme silverMute];
    lockIc.contentMode = UIViewContentModeScaleAspectFit;
    [_card addSubview:lockIc];

    UILabel *secLbl = [UILabel new];
    secLbl.translatesAutoresizingMaskIntoConstraints = NO;
    secLbl.text = @"ENCRYPTED";
    secLbl.font = [UIFont monospacedSystemFontOfSize:8.5 weight:UIFontWeightBold];
    secLbl.textColor = [ZENTheme silverMute];
    [_card addSubview:secLbl];

    UIView *inBox = [UIView new];
    inBox.translatesAutoresizingMaskIntoConstraints = NO;
    inBox.backgroundColor = [ZENTheme black08];
    inBox.layer.cornerRadius = 14;
    inBox.layer.borderWidth = 1.0;
    inBox.layer.borderColor = [ZENTheme hairline].CGColor;
    [_card addSubview:inBox];

    UIImageView *keyIc = [UIImageView new];
    keyIc.translatesAutoresizingMaskIntoConstraints = NO;
    keyIc.image = [UIImage systemImageNamed:@"key.fill"];
    keyIc.tintColor = [ZENTheme silverMute];
    keyIc.contentMode = UIViewContentModeScaleAspectFit;
    [inBox addSubview:keyIc];

    _f = [UITextField new];
    _f.translatesAutoresizingMaskIntoConstraints = NO;
    _f.textColor = [ZENTheme silverHi];
    _f.textAlignment = NSTextAlignmentLeft;
    _f.font = [UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightSemibold];
    _f.autocorrectionType = UITextAutocorrectionTypeNo;
    _f.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
    _f.spellCheckingType = UITextSpellCheckingTypeNo;
    _f.keyboardAppearance = UIKeyboardAppearanceDark;
    _f.returnKeyType = UIReturnKeyDone;
    _f.delegate = self;
    _f.attributedPlaceholder = [[NSAttributedString alloc] initWithString:@"Enter your key here"
        attributes:@{NSForegroundColorAttributeName:[ZENTheme silverMute],
                     NSFontAttributeName:[UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightMedium]}];
    NSString *savedKey = [[NSUserDefaults standardUserDefaults] stringForKey:kSavedKey];
    if (savedKey.length) _f.text = savedKey;
    [inBox addSubview:_f];

    UIButton *pasteBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    pasteBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [pasteBtn setTitle:@"PASTE" forState:0];
    [pasteBtn setTitleColor:[ZENTheme silver] forState:0];
    pasteBtn.titleLabel.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightBold];
    pasteBtn.backgroundColor = [ZENTheme glassFillHi];
    pasteBtn.layer.cornerRadius = 10;
    pasteBtn.layer.borderWidth = 1;
    pasteBtn.layer.borderColor = [ZENTheme hairline].CGColor;
    [pasteBtn addTarget:self action:@selector(pasteKey) forControlEvents:UIControlEventTouchUpInside];
    [inBox addSubview:pasteBtn];

    _btn = [UIButton buttonWithType:UIButtonTypeSystem];
    _btn.translatesAutoresizingMaskIntoConstraints = NO;
    NSMutableAttributedString *btnTitle = [[NSMutableAttributedString alloc] initWithString:@"ACTIVATE"];
    [btnTitle addAttribute:NSForegroundColorAttributeName value:[ZENTheme onSilverButton] range:NSMakeRange(0, btnTitle.length)];
    [btnTitle addAttribute:NSFontAttributeName value:[UIFont systemFontOfSize:14 weight:UIFontWeightHeavy] range:NSMakeRange(0, btnTitle.length)];
    [btnTitle addAttribute:NSKernAttributeName value:@1.0 range:NSMakeRange(0, btnTitle.length)];
    [_btn setAttributedTitle:btnTitle forState:UIControlStateNormal];
    [_btn addTarget:self action:@selector(btnTouchDown) forControlEvents:UIControlEventTouchDown];
    [_btn addTarget:self action:@selector(btnTouchUp) forControlEvents:UIControlEventTouchUpInside|UIControlEventTouchUpOutside|UIControlEventTouchCancel];
    [_btn addTarget:self action:@selector(activate) forControlEvents:UIControlEventTouchUpInside];
    [_card addSubview:_btn];
    ZENApplyModernButton(_btn);

    _sp = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    _sp.translatesAutoresizingMaskIntoConstraints = NO;
    _sp.color = [ZENTheme onSilverButton];
    _sp.hidesWhenStopped = YES;
    _sp.userInteractionEnabled = NO;
    [_card addSubview:_sp];

    // Visible area above the keyboard keeps the card centered while typing.
    UILayoutGuide *visibleGuide = [[UILayoutGuide alloc] init];
    [self.view addLayoutGuide:visibleGuide];

    _msg = [UILabel new];
    _msg.translatesAutoresizingMaskIntoConstraints = NO;
    _msg.textAlignment = NSTextAlignmentCenter;
    _msg.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];
    _msg.numberOfLines = 2;
    _msg.textColor = [ZENTheme silverMute];
    [self.view addSubview:_msg];

    UILabel *foot = [UILabel new];
    foot.translatesAutoresizingMaskIntoConstraints = NO;
    foot.text = @"PROTECTED BY ZEN SECURITY  ·  HWID LINKED";
    foot.font = [UIFont monospacedSystemFontOfSize:8.5 weight:UIFontWeightBold];
    foot.textColor = [ZENTheme silverMute];
    foot.textAlignment = NSTextAlignmentCenter;
    [self.view addSubview:foot];

    [NSLayoutConstraint activateConstraints:@[
        [visibleGuide.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [visibleGuide.bottomAnchor constraintEqualToAnchor:self.view.keyboardLayoutGuide.topAnchor constant:-8],
        [visibleGuide.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [visibleGuide.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],

        [_heroRing.topAnchor constraintEqualToAnchor:visibleGuide.topAnchor constant:34],
        [_heroRing.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [_heroRing.widthAnchor constraintEqualToConstant:60],
        [_heroRing.heightAnchor constraintEqualToConstant:60],
        [_heroImg.centerXAnchor constraintEqualToAnchor:_heroRing.centerXAnchor],
        [_heroImg.centerYAnchor constraintEqualToAnchor:_heroRing.centerYAnchor],
        [_heroImg.widthAnchor constraintEqualToConstant:48],
        [_heroImg.heightAnchor constraintEqualToConstant:48],

        [orbitHost.centerXAnchor constraintEqualToAnchor:_heroRing.centerXAnchor],
        [orbitHost.centerYAnchor constraintEqualToAnchor:_heroRing.centerYAnchor],
        [orbitHost.widthAnchor constraintEqualToConstant:92],
        [orbitHost.heightAnchor constraintEqualToConstant:92],

        [title.topAnchor constraintEqualToAnchor:orbitHost.bottomAnchor constant:0],
        [title.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],

        [subtitle.topAnchor constraintEqualToAnchor:title.bottomAnchor constant:2],
        [subtitle.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:24],
        [subtitle.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-24],

        [_card.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:20],
        [_card.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-20],
        [_card.topAnchor constraintEqualToAnchor:subtitle.bottomAnchor constant:10],

        [cap.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:18],
        [cap.topAnchor constraintEqualToAnchor:_card.topAnchor constant:18],
        [secLbl.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-18],
        [secLbl.centerYAnchor constraintEqualToAnchor:cap.centerYAnchor],
        [lockIc.trailingAnchor constraintEqualToAnchor:secLbl.leadingAnchor constant:-5],
        [lockIc.centerYAnchor constraintEqualToAnchor:secLbl.centerYAnchor],
        [lockIc.widthAnchor constraintEqualToConstant:10],
        [lockIc.heightAnchor constraintEqualToConstant:10],

        [inBox.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:14],
        [inBox.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-14],
        [inBox.topAnchor constraintEqualToAnchor:cap.bottomAnchor constant:12],
        [inBox.heightAnchor constraintEqualToConstant:54],

        [keyIc.leadingAnchor constraintEqualToAnchor:inBox.leadingAnchor constant:14],
        [keyIc.centerYAnchor constraintEqualToAnchor:inBox.centerYAnchor],
        [keyIc.widthAnchor constraintEqualToConstant:16],
        [keyIc.heightAnchor constraintEqualToConstant:16],

        [_f.leadingAnchor constraintEqualToAnchor:keyIc.trailingAnchor constant:10],
        [_f.trailingAnchor constraintEqualToAnchor:pasteBtn.leadingAnchor constant:-8],
        [_f.topAnchor constraintEqualToAnchor:inBox.topAnchor],
        [_f.bottomAnchor constraintEqualToAnchor:inBox.bottomAnchor],

        [pasteBtn.trailingAnchor constraintEqualToAnchor:inBox.trailingAnchor constant:-8],
        [pasteBtn.centerYAnchor constraintEqualToAnchor:inBox.centerYAnchor],
        [pasteBtn.widthAnchor constraintEqualToConstant:62],
        [pasteBtn.heightAnchor constraintEqualToConstant:34],

        [_btn.topAnchor constraintEqualToAnchor:inBox.bottomAnchor constant:16],
        [_btn.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:14],
        [_btn.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-14],
        [_btn.heightAnchor constraintEqualToConstant:52],
        [_btn.bottomAnchor constraintEqualToAnchor:_card.bottomAnchor constant:-16],

        [_sp.trailingAnchor constraintEqualToAnchor:_btn.trailingAnchor constant:-18],
        [_sp.centerYAnchor constraintEqualToAnchor:_btn.centerYAnchor],

        [_msg.topAnchor constraintEqualToAnchor:_card.bottomAnchor constant:12],
        [_msg.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor],
        [_msg.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor],
        [_msg.bottomAnchor constraintLessThanOrEqualToAnchor:foot.topAnchor constant:-8],

        [foot.bottomAnchor constraintEqualToAnchor:visibleGuide.bottomAnchor constant:-8],
        [foot.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:16],
        [foot.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-16],
    ]];

    NSString *autoKey = [[NSUserDefaults standardUserDefaults] stringForKey:kSavedKey];
    if (autoKey.length) {
        _f.text = autoKey;
        [self setFormBusy:YES];
        _msg.text = @"Restoring saved key…";
        _msg.textColor = [ZENTheme silverMute];
        __weak ZENAuthVC *wa = self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 350 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
            [wa activate];
        });
    }
}
-(void)setFormBusy:(BOOL)busy {
    _busy = busy;
    _btn.enabled = !busy;
    _btn.alpha = busy ? 0.72 : 1.0;
    _f.enabled = !busy;
    if (busy) [_sp startAnimating];
    else [_sp stopAnimating];
}
-(void)btnTouchDown{
    if (_busy) return;
    [UIView animateWithDuration:0.12 animations:^{
        self->_btn.transform = CGAffineTransformMakeScale(0.97, 0.97);
    }];
}
-(void)btnTouchUp{
    [UIView animateWithDuration:0.3 delay:0 usingSpringWithDamping:0.62 initialSpringVelocity:0.5 options:0 animations:^{
        self->_btn.transform = CGAffineTransformIdentity;
    } completion:nil];
}
-(void)shakeCard{
    AudioServicesPlaySystemSound(1521);
    UINotificationFeedbackGenerator *h = [UINotificationFeedbackGenerator new];
    [h notificationOccurred:UINotificationFeedbackTypeError];
    CAKeyframeAnimation *shake = [CAKeyframeAnimation animationWithKeyPath:@"position.x"];
    shake.values = @[@(0), @(-10), @(10), @(-7), @(7), @(-3), @(3), @(0)];
    shake.keyTimes = @[@0, @0.15, @0.3, @0.45, @0.6, @0.75, @0.9, @1];
    shake.duration = 0.45;
    shake.additive = YES;
    [_card.layer addAnimation:shake forKey:@"card_shake"];
}
-(void)setStatusMessage:(NSString*)text color:(UIColor*)color {
    _msg.text = text ?: @"";
    _msg.textColor = color ?: [ZENTheme silverMute];
}
-(void)activateFromKeyboard{
    [_f resignFirstResponder];
    [self activate];
}
-(BOOL)textFieldShouldReturn:(UITextField*)textField{
    [self activateFromKeyboard];
    return YES;
}
-(void)pasteKey{
    NSString *pb = [UIPasteboard generalPasteboard].string;
    if (!pb.length) return;
    _f.text = [pb stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    UIImpactFeedbackGenerator *h = [[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleLight];
    [h impactOccurred];
    [self setStatusMessage:@"Key pasted — tap VERIFY & CONTINUE" color:[ZENTheme silverMute]];
}
// Compact premium Access Granted toast: ZEN icon + animated ring + short message.
-(void)showAccessGrantedToastWithCompletion:(void(^)(void))completion {
    if (_toastShown) return;
    _toastShown = YES;
    UINotificationFeedbackGenerator *h = [UINotificationFeedbackGenerator new];
    [h notificationOccurred:UINotificationFeedbackTypeSuccess];

    UIView *toast = [UIView new];
    toast.translatesAutoresizingMaskIntoConstraints = NO;
    toast.backgroundColor = [ZENTheme black12];
    toast.layer.cornerRadius = 25;
    toast.layer.borderWidth = 1.0;
    toast.layer.borderColor = [ZENTheme hairlineStrong].CGColor;
    toast.layer.shadowColor = [ZENTheme silver].CGColor;
    toast.layer.shadowOpacity = 0.40;
    toast.layer.shadowRadius = 20;
    toast.layer.shadowOffset = CGSizeZero;
    toast.alpha = 0;
    toast.transform = CGAffineTransformMakeScale(0.9, 0.9);
    [self.view addSubview:toast];

    UIView *badge = [UIView new];
    badge.translatesAutoresizingMaskIntoConstraints = NO;
    badge.backgroundColor = [ZENTheme black00];
    badge.layer.cornerRadius = 15;
    badge.layer.borderWidth = 1.0;
    badge.layer.borderColor = [[ZENTheme silver] colorWithAlphaComponent:0.55].CGColor;
    [toast addSubview:badge];

    UIImageView *logo = [UIImageView new];
    logo.translatesAutoresizingMaskIntoConstraints = NO;
    logo.contentMode = UIViewContentModeScaleAspectFill;
    logo.layer.cornerRadius = 10;
    logo.layer.masksToBounds = YES;
    logo.image = ZENLogoImage() ?: [UIImage systemImageNamed:@"checkmark"];
    [badge addSubview:logo];

    CAShapeLayer *ring = [CAShapeLayer layer];
    ring.path = [UIBezierPath bezierPathWithOvalInRect:CGRectMake(0, 0, 36, 36)].CGPath;
    ring.fillColor = UIColor.clearColor.CGColor;
    ring.strokeColor = [[ZENTheme silver] colorWithAlphaComponent:0.85].CGColor;
    ring.lineWidth = 1.4;
    ring.lineCap = kCALineCapRound;
    ring.strokeStart = 0.05;
    ring.strokeEnd = 0.30;
    ring.frame = CGRectMake(0, 0, 36, 36);
    [badge.layer addSublayer:ring];
    CABasicAnimation *spin = [CABasicAnimation animationWithKeyPath:@"transform.rotation.z"];
    spin.fromValue = @0;
    spin.toValue = @(M_PI * 2);
    spin.duration = 1.5;
    spin.repeatCount = HUGE_VALF;
    [ring addAnimation:spin forKey:@"zen_toast_orbit"];

    UILabel *lbl = [UILabel new];
    lbl.translatesAutoresizingMaskIntoConstraints = NO;
    lbl.text = @"Access Granted";
    lbl.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightSemibold];
    lbl.textColor = [ZENTheme silverHi];
    [toast addSubview:lbl];

    [NSLayoutConstraint activateConstraints:@[
        [toast.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [toast.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor constant:-40],
        [toast.heightAnchor constraintEqualToConstant:50],
        [badge.leadingAnchor constraintEqualToAnchor:toast.leadingAnchor constant:10],
        [badge.centerYAnchor constraintEqualToAnchor:toast.centerYAnchor],
        [badge.widthAnchor constraintEqualToConstant:30],
        [badge.heightAnchor constraintEqualToConstant:30],
        [logo.centerXAnchor constraintEqualToAnchor:badge.centerXAnchor],
        [logo.centerYAnchor constraintEqualToAnchor:badge.centerYAnchor],
        [logo.widthAnchor constraintEqualToConstant:20],
        [logo.heightAnchor constraintEqualToConstant:20],
        [lbl.leadingAnchor constraintEqualToAnchor:badge.trailingAnchor constant:10],
        [lbl.trailingAnchor constraintEqualToAnchor:toast.trailingAnchor constant:-16],
        [lbl.centerYAnchor constraintEqualToAnchor:toast.centerYAnchor],
    ]];

    [UIView animateWithDuration:0.34 delay:0 usingSpringWithDamping:0.72 initialSpringVelocity:0.6 options:0 animations:^{
        toast.alpha = 1;
        toast.transform = CGAffineTransformIdentity;
    } completion:^(BOOL finished) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.85 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [UIView animateWithDuration:0.22 animations:^{
                toast.alpha = 0;
                toast.transform = CGAffineTransformMakeScale(0.96, 0.96);
            } completion:^(BOOL f2) {
                [toast removeFromSuperview];
                if (completion) completion();
            }];
        });
    }];
}
-(void)activate{
    if (_busy) return;
    NSString *rawKey = _f.text ?: @"";
    NSString *key = [rawKey stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (!key.length) {
        [self shakeCard];
        [self setStatusMessage:@"Enter your license key" color:[ZENTheme danger]];
        return;
    }
    NSString *hwid = ZENGetHWID();
    [self setFormBusy:YES];
    [self setStatusMessage:@"Verifying license…" color:[ZENTheme silverMute]];

    NSString *mdlEnc = [ZENDeviceModelName() stringByAddingPercentEncodingWithAllowedCharacters:NSCharacterSet.URLQueryAllowedCharacterSet] ?: @"iPhone";
    NSString *iosEnc = [[UIDevice currentDevice].systemVersion stringByAddingPercentEncodingWithAllowedCharacters:NSCharacterSet.URLQueryAllowedCharacterSet] ?: @"";
    NSString *keyEnc = [key stringByAddingPercentEncodingWithAllowedCharacters:NSCharacterSet.URLQueryAllowedCharacterSet] ?: @"";
    NSString *urlStr = [NSString stringWithFormat:@"%@/verify?key=%@&device=%@&model=%@&ios=%@", kServerBase, keyEnc, hwid, mdlEnc, iosEnc];
    NSMutableURLRequest *vReq = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]];
    [vReq setCachePolicy:NSURLRequestReloadIgnoringLocalCacheData];
    [vReq setValue:ZENBinaryIntegrityHash() forHTTPHeaderField:@"X-Bin-Hash"];
    [vReq setValue:ZEN_APP_ID forHTTPHeaderField:@"X-App-Id"];
    [vReq setValue:@"ZENInjectorApp/3.4" forHTTPHeaderField:@"User-Agent"];
    vReq.timeoutInterval = 20.0;

    __weak ZENAuthVC *wa = self;
    [[ZENSecureSession() dataTaskWithRequest:vReq completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong ZENAuthVC *sv = wa;
            if (!sv) return;
            [sv setFormBusy:NO];
            if (!d || e) {
                [sv shakeCard];
                [sv setStatusMessage:@"Server unreachable — check connection and try again" color:[ZENTheme danger]];
                return;
            }
            NSDictionary *j = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
            if (![j isKindOfClass:NSDictionary.class]) {
                [sv shakeCard];
                [sv setStatusMessage:@"Unexpected server response" color:[ZENTheme danger]];
                return;
            }
            if (![j[@"valid"] boolValue]) {
                [sv shakeCard];
                if ([j[@"device_banned"] boolValue]) {
                    [sv setStatusMessage:@"DEVICE PERMANENTLY BANNED" color:[ZENTheme danger]];
                    return;
                }
                NSString *reason = [j[@"reason"] isKindOfClass:NSString.class] ? j[@"reason"] : @"Invalid or expired key";
                [sv setStatusMessage:[NSString stringWithFormat:@"Access Denied: %@", reason] color:[ZENTheme danger]];
                return;
            }
            NSString *normKey = [key uppercaseString];
            NSString *sTok = [j[@"session_token"] isKindOfClass:NSString.class] ? j[@"session_token"] : @"";
            NSString *eKey = [j[@"enc_key"] isKindOfClass:NSString.class] ? j[@"enc_key"] : @"";
            ZENSetSessionCreds(normKey, sTok, eKey);
            NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
            [ud setObject:normKey forKey:kSavedKey];
            [ud setBool:YES forKey:kSaveKeyToggle];
            [ud setObject:j[@"created_at"] ?: @"N/A" forKey:kKeyCreatedAt];
            [ud setObject:j[@"expires_at"] ?: @"PERMANENT" forKey:kKeyExpiresAt];
            NSString *rawTier = [j[@"key_type"] isKindOfClass:NSString.class] ? [j[@"key_type"] lowercaseString]
                              : ([j[@"tier"] isKindOfClass:NSString.class] ? [j[@"tier"] lowercaseString] : nil);
            if (!rawTier.length) {
                if ([key containsString:@"ADMIN"]) rawTier = @"admin";
                else if ([key containsString:@"FREE"]) rawTier = @"free";
                else rawTier = @"premium";
            }
            [ud setObject:rawTier forKey:kKeyTier];
            [ud synchronize];

            [sv setStatusMessage:@"Verified" color:[ZENTheme success]];
            ZENPlay(@"Welcome_Baby");
            [sv showAccessGrantedToastWithCompletion:^{
                if (sv.onAuth) sv.onAuth();
            }];
        });
    }] resume];
}
@end

// ── ZENProfileSetupVC — one-time setup right after a key is verified ──
@interface ZENProfileSetupVC : UIViewController<PHPickerViewControllerDelegate, UITextFieldDelegate>
@property (copy) void(^onComplete)(void);
@end
@implementation ZENProfileSetupVC{
    UITextField *_nameField;
    UIImageView *_avatarView;
    UIButton *_continueBtn;
    UIButton *_uploadBtn;
    UILabel *_statusLbl;
    UIView *_card;
    UIView *_avatarWrap;
    NSData *_avatarData;
    BOOL _finishing;
}
-(UIStatusBarStyle)preferredStatusBarStyle{return UIStatusBarStyleLightContent;}
-(void)viewDidLoad{
    [super viewDidLoad];
    self.view.backgroundColor = [ZENTheme black05];
    ZENAddModernBackground(self.view);
    ZENAddFallingParticles(self.view);

    UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(dismissKeyboard)];
    tap.cancelsTouchesInView = NO;
    [self.view addGestureRecognizer:tap];

    UILabel *title = [UILabel new];
    title.translatesAutoresizingMaskIntoConstraints = NO;
    title.text = @"Your Profile";
    title.font = [UIFont systemFontOfSize:25 weight:UIFontWeightHeavy];
    title.textColor = [ZENTheme silverHi];
    title.textAlignment = NSTextAlignmentCenter;
    [ZENTheme applyGlowToLabel:title color:[ZENTheme silver] radius:9];
    [self.view addSubview:title];

    UILabel *sub = [UILabel new];
    sub.translatesAutoresizingMaskIntoConstraints = NO;
    sub.text = @"Set how you appear on ZEN across devices.";
    sub.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightMedium];
    sub.textColor = [ZENTheme silverMute];
    sub.textAlignment = NSTextAlignmentCenter;
    sub.numberOfLines = 0;
    [self.view addSubview:sub];

    _card = [UIView new];
    _card.translatesAutoresizingMaskIntoConstraints = NO;
    _card.backgroundColor = [ZENTheme black12];
    _card.layer.cornerRadius = 24;
    _card.layer.borderWidth = 1.0;
    _card.layer.borderColor = [ZENTheme hairlineStrong].CGColor;
    _card.layer.shadowColor = [ZENTheme silver].CGColor;
    _card.layer.shadowOffset = CGSizeMake(0, 12);
    _card.layer.shadowRadius = 22;
    _card.layer.shadowOpacity = 0.22;
    [self.view addSubview:_card];

    _avatarWrap = [UIView new];
    _avatarWrap.translatesAutoresizingMaskIntoConstraints = NO;
    _avatarWrap.backgroundColor = [ZENTheme black00];
    _avatarWrap.layer.cornerRadius = 49;
    _avatarWrap.layer.borderWidth = 1.4;
    _avatarWrap.layer.borderColor = [ZENTheme hairlineStrong].CGColor;
    _avatarWrap.layer.shadowColor = [ZENTheme silver].CGColor;
    _avatarWrap.layer.shadowOpacity = 0.25;
    _avatarWrap.layer.shadowRadius = 14;
    _avatarWrap.layer.shadowOffset = CGSizeZero;
    [_card addSubview:_avatarWrap];

    _avatarView = [UIImageView new];
    _avatarView.translatesAutoresizingMaskIntoConstraints = NO;
    _avatarView.contentMode = UIViewContentModeScaleAspectFill;
    _avatarView.layer.cornerRadius = 44;
    _avatarView.layer.masksToBounds = YES;
    UIImage *defaultIcon = ZENLogoImage() ?: [UIImage systemImageNamed:@"person.crop.circle.fill"];
    _avatarView.image = defaultIcon;
    [_avatarWrap addSubview:_avatarView];

    _uploadBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    _uploadBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [_uploadBtn setTitle:@"UPLOAD ICON" forState:0];
    [ZENTheme applyGlassSecondaryButton:_uploadBtn radius:12];
    _uploadBtn.titleLabel.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightBold];
    [_uploadBtn addTarget:self action:@selector(uploadIconTap) forControlEvents:UIControlEventTouchUpInside];
    [_card addSubview:_uploadBtn];

    UIButton *defaultBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    defaultBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [defaultBtn setTitle:@"ZEN ICON" forState:0];
    [ZENTheme applyGlassSecondaryButton:defaultBtn radius:12];
    defaultBtn.titleLabel.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightBold];
    [defaultBtn addTarget:self action:@selector(useZenIconTap) forControlEvents:UIControlEventTouchUpInside];
    [_card addSubview:defaultBtn];

    UILabel *cap = [UILabel new];
    cap.translatesAutoresizingMaskIntoConstraints = NO;
    cap.text = @"WHAT IS YOUR NAME?";
    cap.font = [UIFont systemFontOfSize:10 weight:UIFontWeightHeavy];
    cap.textColor = [ZENTheme silverMute];
    [_card addSubview:cap];

    UIView *inBox = [UIView new];
    inBox.translatesAutoresizingMaskIntoConstraints = NO;
    inBox.backgroundColor = [ZENTheme black08];
    inBox.layer.cornerRadius = 14;
    inBox.layer.borderWidth = 1.0;
    inBox.layer.borderColor = [ZENTheme hairline].CGColor;
    [_card addSubview:inBox];

    UIImageView *person = [UIImageView new];
    person.translatesAutoresizingMaskIntoConstraints = NO;
    person.image = [UIImage systemImageNamed:@"person.fill"];
    person.tintColor = [ZENTheme silverMute];
    person.contentMode = UIViewContentModeScaleAspectFit;
    [inBox addSubview:person];

    _nameField = [UITextField new];
    _nameField.translatesAutoresizingMaskIntoConstraints = NO;
    _nameField.textColor = [ZENTheme silverHi];
    _nameField.font = [UIFont systemFontOfSize:15 weight:UIFontWeightSemibold];
    _nameField.autocapitalizationType = UITextAutocapitalizationTypeWords;
    _nameField.autocorrectionType = UITextAutocorrectionTypeNo;
    _nameField.keyboardAppearance = UIKeyboardAppearanceDark;
    _nameField.returnKeyType = UIReturnKeyDone;
    _nameField.delegate = self;
    NSString *saved = ZENProfileNameLocal();
    if (saved.length) _nameField.text = saved;
    _nameField.attributedPlaceholder = [[NSAttributedString alloc] initWithString:@"Your name"
        attributes:@{NSForegroundColorAttributeName:[ZENTheme silverMute],
                     NSFontAttributeName:[UIFont systemFontOfSize:14 weight:UIFontWeightMedium]}];
    [inBox addSubview:_nameField];

    _continueBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    _continueBtn.translatesAutoresizingMaskIntoConstraints = NO;
    NSMutableAttributedString *btnTitle = [[NSMutableAttributedString alloc] initWithString:@"CONTINUE"];
    [btnTitle addAttribute:NSForegroundColorAttributeName value:[ZENTheme onSilverButton] range:NSMakeRange(0, btnTitle.length)];
    [btnTitle addAttribute:NSFontAttributeName value:[UIFont systemFontOfSize:14 weight:UIFontWeightHeavy] range:NSMakeRange(0, btnTitle.length)];
    [btnTitle addAttribute:NSKernAttributeName value:@1.0 range:NSMakeRange(0, btnTitle.length)];
    [_continueBtn setAttributedTitle:btnTitle forState:UIControlStateNormal];
    [_continueBtn addTarget:self action:@selector(continueTap) forControlEvents:UIControlEventTouchUpInside];
    [ZENTheme applySilverPrimaryButton:_continueBtn radius:16];
    [_card addSubview:_continueBtn];

    _statusLbl = [UILabel new];
    _statusLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _statusLbl.textAlignment = NSTextAlignmentCenter;
    _statusLbl.font = [UIFont systemFontOfSize:11.5 weight:UIFontWeightMedium];
    _statusLbl.textColor = [ZENTheme silverMute];
    _statusLbl.numberOfLines = 0;
    _statusLbl.text = @"You can change your name or icon later in Account → Profile.";
    [self.view addSubview:_statusLbl];

    UILayoutGuide *visible = [[UILayoutGuide alloc] init];
    [self.view addLayoutGuide:visible];

    [NSLayoutConstraint activateConstraints:@[
        [visible.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [visible.bottomAnchor constraintEqualToAnchor:self.view.keyboardLayoutGuide.topAnchor constant:-8],
        [visible.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [visible.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],

        [title.topAnchor constraintEqualToAnchor:visible.topAnchor constant:10],
        [title.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [sub.topAnchor constraintEqualToAnchor:title.bottomAnchor constant:4],
        [sub.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:28],
        [sub.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-28],

        [_card.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:20],
        [_card.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-20],
        [_card.topAnchor constraintEqualToAnchor:sub.bottomAnchor constant:16],
        [_card.bottomAnchor constraintLessThanOrEqualToAnchor:visible.bottomAnchor constant:-6],

        [_avatarWrap.topAnchor constraintEqualToAnchor:_card.topAnchor constant:22],
        [_avatarWrap.centerXAnchor constraintEqualToAnchor:_card.centerXAnchor],
        [_avatarWrap.widthAnchor constraintEqualToConstant:98],
        [_avatarWrap.heightAnchor constraintEqualToConstant:98],
        [_avatarView.centerXAnchor constraintEqualToAnchor:_avatarWrap.centerXAnchor],
        [_avatarView.centerYAnchor constraintEqualToAnchor:_avatarWrap.centerYAnchor],
        [_avatarView.widthAnchor constraintEqualToConstant:88],
        [_avatarView.heightAnchor constraintEqualToConstant:88],

        [_uploadBtn.topAnchor constraintEqualToAnchor:_avatarWrap.bottomAnchor constant:14],
        [_uploadBtn.trailingAnchor constraintEqualToAnchor:_card.centerXAnchor constant:-5],
        [_uploadBtn.widthAnchor constraintEqualToConstant:128],
        [_uploadBtn.heightAnchor constraintEqualToConstant:38],
        [defaultBtn.topAnchor constraintEqualToAnchor:_uploadBtn.topAnchor],
        [defaultBtn.leadingAnchor constraintEqualToAnchor:_card.centerXAnchor constant:5],
        [defaultBtn.widthAnchor constraintEqualToConstant:128],
        [defaultBtn.heightAnchor constraintEqualToConstant:38],

        [cap.topAnchor constraintEqualToAnchor:_uploadBtn.bottomAnchor constant:20],
        [cap.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:18],

        [inBox.topAnchor constraintEqualToAnchor:cap.bottomAnchor constant:10],
        [inBox.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:14],
        [inBox.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-14],
        [inBox.heightAnchor constraintEqualToConstant:52],
        [person.leadingAnchor constraintEqualToAnchor:inBox.leadingAnchor constant:14],
        [person.centerYAnchor constraintEqualToAnchor:inBox.centerYAnchor],
        [person.widthAnchor constraintEqualToConstant:16],
        [person.heightAnchor constraintEqualToConstant:16],
        [_nameField.leadingAnchor constraintEqualToAnchor:person.trailingAnchor constant:10],
        [_nameField.trailingAnchor constraintEqualToAnchor:inBox.trailingAnchor constant:-14],
        [_nameField.topAnchor constraintEqualToAnchor:inBox.topAnchor],
        [_nameField.bottomAnchor constraintEqualToAnchor:inBox.bottomAnchor],

        [_continueBtn.topAnchor constraintEqualToAnchor:inBox.bottomAnchor constant:16],
        [_continueBtn.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:14],
        [_continueBtn.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-14],
        [_continueBtn.heightAnchor constraintEqualToConstant:52],
        [_continueBtn.bottomAnchor constraintEqualToAnchor:_card.bottomAnchor constant:-16],

        [_statusLbl.topAnchor constraintEqualToAnchor:_card.bottomAnchor constant:12],
        [_statusLbl.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:28],
        [_statusLbl.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-28],
        [_statusLbl.bottomAnchor constraintLessThanOrEqualToAnchor:visible.bottomAnchor constant:-4],
    ]];
}
-(void)viewDidAppear:(BOOL)animated{
    [super viewDidAppear:animated];
    if (!_nameField.text.length) [_nameField becomeFirstResponder];
}
-(void)dismissKeyboard{
    [self.view endEditing:YES];
}
-(BOOL)textFieldShouldReturn:(UITextField *)textField{
    [textField resignFirstResponder];
    [self continueTap];
    return YES;
}
-(void)shakeCard{
    AudioServicesPlaySystemSound(1521);
    UINotificationFeedbackGenerator *h = [UINotificationFeedbackGenerator new];
    [h notificationOccurred:UINotificationFeedbackTypeError];
    CAKeyframeAnimation *shake = [CAKeyframeAnimation animationWithKeyPath:@"position.x"];
    shake.values = @[@(0), @(-10), @(10), @(-7), @(7), @(-3), @(3), @(0)];
    shake.keyTimes = @[@0, @0.15, @0.3, @0.45, @0.6, @0.75, @0.9, @1];
    shake.duration = 0.42;
    shake.additive = YES;
    [_card.layer addAnimation:shake forKey:@"profile_shake"];
}
-(void)uploadIconTap{
    PHPickerConfiguration *cfg = [[PHPickerConfiguration alloc] init];
    cfg.filter = [PHPickerFilter imagesFilter];
    cfg.selectionLimit = 1;
    PHPickerViewController *pk = [[PHPickerViewController alloc] initWithConfiguration:cfg];
    pk.delegate = self;
    [self presentViewController:pk animated:YES completion:nil];
}
-(void)picker:(PHPickerViewController *)picker didFinishPicking:(NSArray<PHPickerResult *> *)results{
    [picker dismissViewControllerAnimated:YES completion:nil];
    PHPickerResult *r = results.firstObject;
    if (!r) return;
    if (![r.itemProvider canLoadObjectOfClass:UIImage.class]) return;
    __weak ZENProfileSetupVC *wp = self;
    [r.itemProvider loadObjectOfClass:UIImage.class completionHandler:^(UIImage *img, NSError *err) {
        if (!img) return;
        UIImage *small = ZENResizedAvatar(img, 512);
        NSData *d = UIImageJPEGRepresentation(small, 0.82);
        if (!d.length) return;
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong ZENProfileSetupVC *sv = wp;
            if (!sv) return;
            sv->_avatarData = d;
            sv->_avatarView.image = [UIImage imageWithData:d];
            [sv->_uploadBtn setTitle:@"CHANGE ICON" forState:0];
            sv->_statusLbl.text = @"Profile icon ready. Tap CONTINUE to save.";
            sv->_statusLbl.textColor = [ZENTheme silverMute];
            UIImpactFeedbackGenerator *h = [[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleLight];
            [h impactOccurred];
        });
    }];
}
-(void)useZenIconTap{
    _avatarData = nil;
    _avatarView.image = ZENLogoImage() ?: [UIImage systemImageNamed:@"person.crop.circle.fill"];
    [_uploadBtn setTitle:@"UPLOAD ICON" forState:0];
    _statusLbl.text = @"Default ZEN icon selected.";
    _statusLbl.textColor = [ZENTheme silverMute];
}
-(void)continueTap{
    if (_finishing) return;
    [self.view endEditing:YES];
    NSString *name = [_nameField.text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (!name.length) {
        [self shakeCard];
        _statusLbl.text = @"Please enter your name to continue.";
        _statusLbl.textColor = [ZENTheme danger];
        [_nameField becomeFirstResponder];
        return;
    }
    if (name.length > 40) name = [name substringToIndex:40];
    _finishing = YES;
    _continueBtn.enabled = NO;
    _continueBtn.alpha = 0.75;

    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    [ud setObject:name forKey:@"zen_profile_name"];
    NSString *key = [[ud stringForKey:kSavedKey] uppercaseString] ?: @"";
    [ud setObject:key forKey:@"zen_profile_setup_key"];
    [ud setBool:YES forKey:@"zen_profile_setup_done"];
    NSString *avPath = ZENProfileAvatarPath();
    if (_avatarData.length) {
        [_avatarData writeToFile:avPath atomically:YES];
    } else if ([[NSFileManager defaultManager] fileExistsAtPath:avPath]) {
        [[NSFileManager defaultManager] removeItemAtPath:avPath error:nil];
    }
    [ud synchronize];

    // Upload profile to the backend (Key → Profile → Device → HWID). Local save is
    // already complete; a failed upload stays pending and is retried by MainVC.
    ZENProfileSyncOnline(name, _avatarData, nil);

    UINotificationFeedbackGenerator *h = [UINotificationFeedbackGenerator new];
    [h notificationOccurred:UINotificationFeedbackTypeSuccess];
    _statusLbl.text = @"Profile saved.";
    _statusLbl.textColor = [ZENTheme success];
    __weak ZENProfileSetupVC *wp = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.35 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        __strong ZENProfileSetupVC *sv = wp;
        if (sv && sv.onComplete) sv.onComplete();
    });
}
@end

// ── ZENMainVC ──────────────────────────────────────────────────────
// Phase-3 screen identifiers. The bottom dock only has three roots
// (Home / Account / Settings); Home drills down Game -> Category -> Functions.
static const NSInteger ZENScreenHome      = 0;
static const NSInteger ZENScreenGame      = 1;
static const NSInteger ZENScreenFunctions = 2;
static const NSInteger ZENScreenAccount   = 3;
static const NSInteger ZENScreenSettings  = 4;

@interface ZENMainVC : UIViewController<UITableViewDataSource,UITableViewDelegate,PHPickerViewControllerDelegate>
@property (nonatomic, strong) NSString *selectedGameMode;
@property (nonatomic, copy) NSString *lastTargetError;
@end
@implementation ZENMainVC{
    ZENConfig*_cfg;NSInteger _tab;              // _tab == selected category / option index
    NSMutableSet<NSString*> *_activeSlotKeys;
    UILabel*_connLbl,*_verLbl,*_headerConn;
    UITableView*_tv;
    NSArray<UIButton*>*_tabBtns;                // floating dock: HOME / ACCOUNT / SETTINGS
    NSInteger _navSel;                          // dock selection (0 home, 1 account, 2 settings)
    NSInteger _screen;                          // active screen (ZENScreen*)
    UIView *_modeOverlay;
    UIView *_typeContainer;
    UIView *_accountContainer;
    UILabel *_modeBadgeLbl;
    UIView *_systemView, *_tabBar, *_tabIndicator;
    UIButton *_cleanCacheBtn, *_methodBtn;
    NSLayoutConstraint *_tvTopPlain;
    UILabel *_cacheStatusLbl, *_timerLbl, *_timerStatusLbl;

    UIActivityIndicatorView *_cacheSpin;
    NSTimer *_clockTimer;
    CALayer *_secHand, *_minHand, *_hrHand;

    // ── Phase 3: Home -> Game -> Category -> Functions ──
    UIView *_homeView, *_gameView;
    UIView *_brandBar, *_typePill, *_accentBar;
    UILabel *_secTitleLbl;
    UIButton *_topBackBtn;
    NSLayoutConstraint *_topBackW, *_topIconLead;
    UILabel *_topTitle, *_topSub;
    UIStackView *_gamesStack, *_catStack;
    UILabel *_gameNameLbl, *_gameDescLbl, *_gameModeLbl;
    UIImageView *_gameHeaderIcon;
    NSArray<NSDictionary*> *_v2Games, *_v2Categories;
    NSString *_currentGameSlug;

    // ── Phase 4: v2 online functions + sub-page navigation ──
    NSArray<ZENSlot*> *_v2Slots;          // bridged functions for the open category
    BOOL _usingV2Functions;
    BOOL _functionsLoading;
    BOOL _categoriesLoading;
    NSDictionary *_selectedCategory;
    UILabel *_functionsStatusLbl;
    UIView *_drillBar;
    NSLayoutConstraint *_drillH;
    UIView *_detailView, *_detailHost;
    UILabel *_detailTitle;
    UIButton *_detailBack;
    NSString *_profileName;
    NSString *_profileAvatarPath;

    // ON/OFF toggle state machine: at most ONE active function at a time.
    BOOL _toggleBusy;                  // an apply/restore operation is in flight
    NSString *_busyKey;                // key of the slot being applied/restored
    BOOL _busyRequestedOn;             // switch position requested for _busyKey
    NSString *_functionsError;         // last online functions load error (shown when list empty)
    NSMutableDictionary<NSString*,NSArray*> *_prefetchedCategories;
    NSMutableDictionary<NSString*,NSArray*> *_prefetchedFunctions;
}
-(NSMutableSet<NSString*> *)activeSlotKeys {
    if (!_activeSlotKeys) _activeSlotKeys = [NSMutableSet set];
    return _activeSlotKeys;
}
-(NSString *)slotStateKey:(ZENSlot *)slot opt:(NSInteger)opt {
    NSString *mode = self.selectedGameMode.length ? self.selectedGameMode : @"FFTH";
    return [NSString stringWithFormat:@"%@:%ld:%ld", mode, (long)opt, (long)slot.slotId];
}
-(NSString *)activeSlotKey {
    return [[self activeSlotKeys] anyObject];
}
-(BOOL)isSlotActive:(ZENSlot *)slot opt:(NSInteger)opt {
    return [[self activeSlotKeys] containsObject:[self slotStateKey:slot opt:opt]];
}
// Single-active invariant: activating a slot replaces any previously active key.
-(void)setSlotActive:(ZENSlot *)slot opt:(NSInteger)opt active:(BOOL)active {
    NSString *key = [self slotStateKey:slot opt:opt];
    if (active) {
        [[self activeSlotKeys] removeAllObjects];
        [[self activeSlotKeys] addObject:key];
    } else {
        [[self activeSlotKeys] removeObject:key];
    }
}
-(NSInteger)optForCurrentTab {
    if (_tab == 0) return 1;
    if (_tab == 1) return 4;
    if (_tab == 2) return 3;
    return 5;
}
-(NSString *)cellStatusTextForON:(BOOL)on {
    return on ? @"ON - ACTIVE" : @"OFF - READY";
}
-(void)dealloc{[_clockTimer invalidate];_clockTimer=nil;}
-(UIStatusBarStyle)preferredStatusBarStyle{return UIStatusBarStyleLightContent;}
-(NSArray<ZENSlot*>*)currentSlots{
    // Phase 4: when a backend category is opened we show its live v2 functions,
    // already scoped to the selected game/category and bridged into ZENSlot.
    if (_usingV2Functions && _v2Slots) return _v2Slots;
    if(!_cfg || _tab==4)return @[];
    NSArray<ZENSlot*>*raw = nil;
    if (_tab == 0) raw = _cfg.opt1;
    else if (_tab == 1) raw = _cfg.opt4;
    else if (_tab == 2) raw = _cfg.opt3;
    else if (_tab == 3) raw = _cfg.opt5;
    NSMutableArray<ZENSlot*>*filtered = [NSMutableArray array];
    BOOL isMax = [self.selectedGameMode isEqualToString:@"FFMAX"];
    NSString *keyTier = [[[NSUserDefaults standardUserDefaults] stringForKey:kKeyTier] ?: @"premium" lowercaseString];
    for(ZENSlot* s in raw){
        NSString *sTier = (s.tier.length > 0) ? s.tier.lowercaseString : @"user";
        if ([keyTier isEqualToString:@"free"]) {
            if (![sTier isEqualToString:@"free"]) continue;
        } else if (![keyTier isEqualToString:@"admin"]) {
            if ([sTier isEqualToString:@"admin"]) continue;
        }
        NSString *sName = s.name ? s.name.uppercaseString : @"";
        NSString *sDesc = s.desc ? s.desc.uppercaseString : @"";
        
        // Strict game mode exclusion by slot name and description
        if (isMax) {
            if ([sName containsString:@"FFTH"] || [sName containsString:@"NORMAL"] ||
                [sDesc containsString:@"FFTH"] || [sDesc containsString:@"NORMAL"]) continue;
            if (s.ffthPath.length > 0 && s.ffmaxPath.length == 0) continue;
        } else {
            if ([sName containsString:@"FFMAX"] || [sName containsString:@" MAX"] || [sName hasSuffix:@"MAX"] ||
                [sDesc containsString:@"FFMAX"] || [sDesc containsString:@" MAX"] || [sDesc hasSuffix:@"MAX"]) continue;
            if (s.ffmaxPath.length > 0 && s.ffthPath.length == 0) continue;
        }
        
        [filtered addObject:s];
    }
    return filtered;
}
static NSString *ZENContainerPathViaCMClass(uint64_t cmClass, NSString *bundleId) {
    if (!bundleId.length) return nil;
    void *mgr = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_LAZY);
    if (!mgr) return nil;
    void *(*q_create)(void) = dlsym(mgr, "container_query_create");
    void (*q_set_class)(void *, uint64_t) = dlsym(mgr, "container_query_set_class");
    void (*q_set_ids)(void *, void *) = dlsym(mgr, "container_query_set_identifiers");
    void *(*q_single)(void *) = dlsym(mgr, "container_query_get_single_result");
    const char *(*c_get_path)(void *) = dlsym(mgr, "container_object_get_path") ?: dlsym(mgr, "container_get_path");
    void (*q_free)(void *) = dlsym(mgr, "container_query_free");
    void *(*xpc_str)(const char *) = dlsym(RTLD_DEFAULT, "xpc_string_create");
    void *(*xpc_arr)(const void *const *, size_t) = dlsym(RTLD_DEFAULT, "xpc_array_create");
    void (*xpc_rel)(void *) = dlsym(RTLD_DEFAULT, "xpc_release");
    if (!q_create || !q_set_class || !q_set_ids || !q_single || !c_get_path || !q_free || !xpc_str || !xpc_rel) return nil;

    NSString *outPath = nil;
    for (int mode = 0; mode < 2 && !outPath; mode++) {
        void *q = q_create();
        if (!q) break;
        q_set_class(q, cmClass);
        void *s = xpc_str(bundleId.UTF8String);
        void *arg = (mode == 0 && xpc_arr && s) ? xpc_arr((const void *const *)&s, 1) : s;
        if (arg) {
            q_set_ids(q, arg);
            void *res = q_single(q);
            if (res) {
                const char *p = c_get_path(res);
                if (p && p[0]) {
                    outPath = [NSString stringWithUTF8String:p];
                    if ([outPath hasPrefix:@"/var/"]) outPath = [@"/private" stringByAppendingString:outPath];
                }
            }
            if (arg != s) xpc_rel(arg);
        }
        if (s) xpc_rel(s);
        q_free(q);
    }
    return outPath;
}

static NSString *ZENFindContainerViaCMIterate(NSString *gameId, BOOL wantMax) {
    void *mgr = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_LAZY);
    if (!mgr) return nil;
    void *(*q_create)(void) = dlsym(mgr, "container_query_create");
    void (*q_set_class)(void *, uint64_t) = dlsym(mgr, "container_query_set_class");
    bool (*q_iter)(void *, bool (^)(void *)) = dlsym(mgr, "container_query_iterate_results_sync");
    const char *(*c_get_id)(void *) = dlsym(mgr, "container_object_get_identifier") ?: dlsym(mgr, "container_result_get_identifier") ?: dlsym(mgr, "container_get_identifier");
    const char *(*c_get_path)(void *) = dlsym(mgr, "container_object_get_path") ?: dlsym(mgr, "container_get_path");
    void (*q_free)(void *) = dlsym(mgr, "container_query_free");
    if (!q_create || !q_set_class || !q_iter || !c_get_id || !c_get_path || !q_free) return nil;

    void *q = q_create();
    if (!q) return nil;
    q_set_class(q, 2);
    __block NSString *exact = nil;
    __block NSString *fuzzy = nil;
    q_iter(q, ^bool(void *res) {
        if (!res) return true;
        const char *cid = c_get_id(res);
        const char *cp = c_get_path(res);
        if (!cid || !cp) return true;
        NSString *ident = [NSString stringWithUTF8String:cid];
        NSString *path = [NSString stringWithUTF8String:cp];
        if ([path hasPrefix:@"/var/"]) path = [@"/private" stringByAppendingString:path];
        if ([ident isEqualToString:gameId]) {
            exact = path;
            return false;
        }
        NSString *low = ident.lowercaseString;
        if (!fuzzy && [low containsString:@"freefire"] && ((wantMax && [low containsString:@"max"]) || (!wantMax && ![low containsString:@"max"]))) {
            fuzzy = path;
        }
        return true;
    });
    q_free(q);
    return exact ?: fuzzy;
}

static BOOL ZENVerifyContainerMatchesGame(NSString *cDir, NSString *gameId, BOOL requirePositive) {
    if (!cDir.length || !gameId.length) return NO;
    if (FFWorseQueryGrantPath(cDir, NO) < 0) return NO;
    NSString *cc = [cDir stringByAppendingPathComponent:@"Documents/contentcache"];
    FFWorseQueryGrantPath(cc, NO);
    struct stat ccSt;
    if (lstat(cc.fileSystemRepresentation, &ccSt) != 0) return NO;
    NSString *lsBid = wq_bundle_id_for_container(cDir);
    if (lsBid.length > 0) {
        return [lsBid isEqualToString:gameId];
    }
    NSString *metaPath = [cDir stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
    NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:metaPath];
    NSString *ident = [meta[@"MCMMetadataIdentifier"] isKindOfClass:NSString.class] ? meta[@"MCMMetadataIdentifier"] : nil;
    if (ident.length > 0) {
        return [ident isEqualToString:gameId];
    }
    NSString *prefPath = [cDir stringByAppendingPathComponent:[NSString stringWithFormat:@"Library/Preferences/%@.plist", gameId]];
    if ([NSFileManager.defaultManager fileExistsAtPath:prefPath]) {
        return YES;
    }
    return !requirePositive;
}

static NSString *ZENFindContainerFromCSStore(NSString *gameId) {
    NSMutableArray<NSString *> *cacheDirs = [NSMutableArray array];
    NSString *lsdRoot = ZENContainerPathViaCMClass(10, @"systemgroup.com.apple.lsd");
    if (lsdRoot.length > 0) {
        [cacheDirs addObject:[lsdRoot stringByAppendingPathComponent:@"Library/Caches"]];
    }
    [cacheDirs addObject:@"/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.lsd/Library/Caches"];
    [cacheDirs addObject:@"/private/var/mobile/Library/Caches"];

    // Also scan /private/var/containers/Shared/SystemGroup/<UUID>/Library/Caches if grantable
    NSString *sysGrpRoot = @"/private/var/containers/Shared/SystemGroup";
    if (FFWorseQueryGrantPath(sysGrpRoot, NO) >= 0) {
        NSArray<NSString *> *sgUUIDs = [NSFileManager.defaultManager contentsOfDirectoryAtPath:sysGrpRoot error:nil];
        for (NSString *u in sgUUIDs ?: @[]) {
            if (u.length >= 16) {
                [cacheDirs addObject:[[sysGrpRoot stringByAppendingPathComponent:u] stringByAppendingPathComponent:@"Library/Caches"]];
            }
        }
    }

    NSFileManager *fm = NSFileManager.defaultManager;
    NSData *needle = [gameId dataUsingEncoding:NSUTF8StringEncoding];
    NSData *appPrefix = [@"Containers/Data/Application/" dataUsingEncoding:NSUTF8StringEncoding];
    if (!needle.length || !appPrefix.length) return nil;

    for (NSString *dir in cacheDirs) {
        FFWorseQueryGrantPath(dir, NO);
        NSArray<NSString *> *files = [fm contentsOfDirectoryAtPath:dir error:nil];
        for (NSString *f in files ?: @[]) {
            if (![f hasPrefix:@"com.apple.LaunchServices-"] || ![f hasSuffix:@".csstore"]) continue;
            NSString *full = [dir stringByAppendingPathComponent:f];
            FFWorseQueryGrantPath(full, NO);
            NSData *data = [NSData dataWithContentsOfFile:full options:NSDataReadingMappedIfSafe error:nil];
            if (!data.length || data.length > 64 * 1024 * 1024) continue;
            NSUInteger pos = 0;
            while (pos < data.length) {
                NSRange hit = [data rangeOfData:needle options:0 range:NSMakeRange(pos, data.length - pos)];
                if (hit.location == NSNotFound) break;
                NSUInteger winStart = (hit.location > 4096) ? (hit.location - 4096) : 0;
                NSUInteger winEnd = MIN(data.length, hit.location + 8192);
                NSRange winRange = NSMakeRange(winStart, winEnd - winStart);
                NSRange pHit = [data rangeOfData:appPrefix options:0 range:winRange];
                if (pHit.location != NSNotFound && NSMaxRange(pHit) + 36 <= data.length) {
                    NSString *uuidStr = [[NSString alloc] initWithBytes:(const uint8_t *)data.bytes + NSMaxRange(pHit) length:36 encoding:NSASCIIStringEncoding];
                    if (uuidStr.length == 36 && [[NSUUID alloc] initWithUUIDString:uuidStr]) {
                        NSString *cand = [@"/private/var/mobile/Containers/Data/Application" stringByAppendingPathComponent:uuidStr];
                        if (ZENVerifyContainerMatchesGame(cand, gameId, YES)) {
                            return cand;
                        }
                    }
                }
                pos = NSMaxRange(hit);
            }
        }
    }
    return nil;
}

static NSMutableDictionary<NSString *, NSString *> *ZENFoundContainers = nil;
static BOOL ZENScanInProgress = NO;
static BOOL ZENScanDone = NO;
static NSString *ZENDebugScanInfo = @"not_started";

static void ZENParseCSStoreFileForGames(NSString *fullPath) {
    NSData *data = [NSData dataWithContentsOfFile:fullPath options:NSDataReadingMappedIfSafe error:nil];
    if (!data.length || data.length > 64 * 1024 * 1024) return;
    NSData *appPrefix = [@"Containers/Data/Application/" dataUsingEncoding:NSUTF8StringEncoding];
    for (NSString *gid in @[@"com.dts.freefireth", @"com.dts.freefiremax"]) {
        if (ZENFoundContainers[gid]) continue;
        NSData *needle = [gid dataUsingEncoding:NSUTF8StringEncoding];
        NSUInteger pos = 0;
        while (pos < data.length) {
            NSRange hit = [data rangeOfData:needle options:0 range:NSMakeRange(pos, data.length - pos)];
            if (hit.location == NSNotFound) break;
            NSUInteger winStart = (hit.location > 4096) ? (hit.location - 4096) : 0;
            NSUInteger winEnd = MIN(data.length, hit.location + 8192);
            NSRange winRange = NSMakeRange(winStart, winEnd - winStart);
            NSRange pHit = [data rangeOfData:appPrefix options:0 range:winRange];
            if (pHit.location != NSNotFound && NSMaxRange(pHit) + 36 <= data.length) {
                NSString *uuidStr = [[NSString alloc] initWithBytes:(const uint8_t *)data.bytes + NSMaxRange(pHit) length:36 encoding:NSASCIIStringEncoding];
                if (uuidStr.length == 36 && [[NSUUID alloc] initWithUUIDString:uuidStr]) {
                    NSString *cand = [@"/private/var/mobile/Containers/Data/Application" stringByAppendingPathComponent:uuidStr];
                    if (ZENVerifyContainerMatchesGame(cand, gid, YES)) {
                        @synchronized (ZENFoundContainers) {
                            ZENFoundContainers[gid] = cand;
                        }
                        break;
                    }
                }
            }
            pos = NSMaxRange(hit);
        }
    }
}

void ZENPrewarmContainersAsync(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        ZENFoundContainers = [NSMutableDictionary dictionary];
    });
    if (ZENScanInProgress || ZENScanDone) return;
    ZENScanInProgress = YES;
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
        @autoreleasepool {
            if (FFWorseQuerySupported() && FFWorseQueryPrepare()) {
                NSString *th = FFWorseQueryDataContainerCandidate(@"com.dts.freefireth");
                if (th.length > 0) {
                    @synchronized (ZENFoundContainers) { ZENFoundContainers[@"com.dts.freefireth"] = th; }
                    [[NSUserDefaults standardUserDefaults] setObject:th forKey:@"ZENSavedContainerV2_com.dts.freefireth"];
                }
                NSString *mx = FFWorseQueryDataContainerCandidate(@"com.dts.freefiremax");
                if (mx.length > 0) {
                    @synchronized (ZENFoundContainers) { ZENFoundContainers[@"com.dts.freefiremax"] = mx; }
                    [[NSUserDefaults standardUserDefaults] setObject:mx forKey:@"ZENSavedContainerV2_com.dts.freefiremax"];
                }
                if (th.length > 0 || mx.length > 0) {
                    ZENDebugScanInfo = @"wq_ls_ok";
                    ZENScanInProgress = NO;
                    ZENScanDone = YES;
                    return;
                }
            }
            int (*fn_fsgetpath)(char *, size_t, fsid_t *, uint64_t) = dlsym(RTLD_DEFAULT, "fsgetpath");
            if (fn_fsgetpath && FFWorseQuerySupported() && FFWorseQueryPrepare()) {
                struct statfs sfs;
                if (statfs("/private/var/mobile", &sfs) == 0) {
                    fsid_t fsid = sfs.f_fsid;
                    struct stat stHome = {0}, stRoot = {0};
                    stat(NSHomeDirectory().fileSystemRepresentation, &stHome);
                    stat("/private/var/mobile/Containers/Data/Application", &stRoot);

                    NSMutableSet<NSString *> *seenUUIDs = [NSMutableSet set];
                    __block volatile int fsHits = 0, csHits = 0, appHits = 0;

                    void (^scanRange)(uint64_t, uint64_t) = ^(uint64_t startIno, uint64_t endIno) {
                        if (endIno < startIno) return;
                        uint64_t total = endIno - startIno + 1;
                        uint64_t workers = 4;
                        uint64_t chunk = (total + workers - 1) / workers;
                        dispatch_apply(workers, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^(size_t w) {
                            uint64_t s = startIno + (uint64_t)w * chunk;
                            uint64_t e = MIN(endIno, s + chunk - 1);
                            char buf[1024];
                            for (uint64_t ino = s; ino <= e; ino++) {
                                @synchronized (ZENFoundContainers) {
                                    if (ZENFoundContainers[@"com.dts.freefireth"] && ZENFoundContainers[@"com.dts.freefiremax"]) return;
                                }
                                int r = fn_fsgetpath(buf, sizeof(buf), &fsid, ino);
                                if (r <= 0) continue;
                                __sync_fetch_and_add(&fsHits, 1);
                                if (strstr(buf, "com.apple.LaunchServices-") && strstr(buf, ".csstore")) {
                                    __sync_fetch_and_add(&csHits, 1);
                                    NSString *csPath = [NSString stringWithUTF8String:buf];
                                    if (csPath.length > 0 && FFWorseQueryGrantPath(csPath, NO) >= 0) {
                                        ZENParseCSStoreFileForGames(csPath);
                                    }
                                    continue;
                                }
                                const char *appMarker = strstr(buf, "/Containers/Data/Application/");
                                if (appMarker) {
                                    const char *uStart = appMarker + strlen("/Containers/Data/Application/");
                                    if (strlen(uStart) >= 36 && (strcasestr(buf, "freefire") != NULL)) {
                                        NSString *uuid = [[NSString alloc] initWithBytes:uStart length:36 encoding:NSASCIIStringEncoding];
                                        BOOL isNew = NO;
                                        @synchronized (seenUUIDs) {
                                            if (uuid.length == 36 && ![seenUUIDs containsObject:uuid] && [[NSUUID alloc] initWithUUIDString:uuid]) {
                                                [seenUUIDs addObject:uuid];
                                                isNew = YES;
                                            }
                                        }
                                        if (isNew) {
                                            __sync_fetch_and_add(&appHits, 1);
                                            NSString *cDir = [@"/private/var/mobile/Containers/Data/Application" stringByAppendingPathComponent:uuid];
                                            if (FFWorseQueryGrantPath(cDir, NO) >= 0) {
                                                NSString *metaPath = [cDir stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
                                                NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:metaPath];
                                                NSString *ident = [meta[@"MCMMetadataIdentifier"] isKindOfClass:NSString.class] ? meta[@"MCMMetadataIdentifier"] : nil;
                                                NSString *key = ident.length > 0 ? ident : (strcasestr(buf, "freefiremax") ? @"com.dts.freefiremax" : @"com.dts.freefireth");
                                                @synchronized (ZENFoundContainers) {
                                                    ZENFoundContainers[key] = cDir;
                                                }
                                                [[NSUserDefaults standardUserDefaults] setObject:cDir forKey:[@"ZENSavedContainerV2_" stringByAppendingString:key]];
                                            }
                                        }
                                    }
                                }
                                if ((ino & 0x3FFFF) == 0) {
                                    ZENDebugScanInfo = [NSString stringWithFormat:@"ino=%llu h=%d cs=%d app=%d", (unsigned long long)stHome.st_ino, fsHits, csHits, appHits];
                                }
                            }
                        });
                    };

                    ZENDebugScanInfo = [NSString stringWithFormat:@"scanning ino=%llu", (unsigned long long)stHome.st_ino];
                    if (stHome.st_ino > 0) {
                        uint64_t lo = (stHome.st_ino > 2000000) ? (stHome.st_ino - 2000000) : 1;
                        scanRange(lo, stHome.st_ino + 200000);
                    }
                    scanRange(1, 5000000);
                    if (stRoot.st_ino > 0) {
                        uint64_t rlo = (stRoot.st_ino > 2000000) ? (stRoot.st_ino - 2000000) : 1;
                        scanRange(rlo, stRoot.st_ino + 2000000);
                    }
                    // Step backwards up to 50M inodes from stHome in 4M chunks
                    if (stHome.st_ino > 2000000) {
                        uint64_t curHigh = stHome.st_ino - 2000000;
                        uint64_t minLow = (stHome.st_ino > 50000000) ? (stHome.st_ino - 50000000) : 1;
                        while (curHigh > minLow) {
                            @synchronized (ZENFoundContainers) {
                                if (ZENFoundContainers[@"com.dts.freefireth"] && ZENFoundContainers[@"com.dts.freefiremax"]) break;
                            }
                            uint64_t curLow = (curHigh > 4000000) ? (curHigh - 4000000) : minLow;
                            if (curLow < minLow) curLow = minLow;
                            scanRange(curLow, curHigh);
                            if (curLow <= minLow) break;
                            curHigh = curLow - 1;
                        }
                    }
                    ZENDebugScanInfo = [NSString stringWithFormat:@"ino=%llu h=%d cs=%d app=%d", (unsigned long long)stHome.st_ino, fsHits, csHits, appHits];
                } else {
                    ZENDebugScanInfo = @"statfs_fail";
                }
            } else {
                ZENDebugScanInfo = fn_fsgetpath ? @"wq_not_ready" : @"no_fsgetpath";
            }
            ZENScanInProgress = NO;
            ZENScanDone = YES;
        }
    });
}

static NSString *ZENFindContainerForMode(NSString *gameId, NSString *mode, NSString **debugOut) {
    BOOL wantMax = [mode isEqualToString:@"FFMAX"];
    // 1. Live LaunchServices / LSApplicationProxy lookup first so stale cached UUIDs never win
    NSString *liveCand = FFWorseQueryDataContainerCandidate(gameId);
    if (liveCand.length > 0 && FFWorseQueryGrantPath(liveCand, NO) >= 0) {
        @synchronized (ZENFoundContainers) { ZENFoundContainers[gameId] = liveCand; }
        [[NSUserDefaults standardUserDefaults] setObject:liveCand forKey:[@"ZENSavedContainerV2_" stringByAppendingString:gameId]];
        return liveCand;
    }

    // 2. Instant in-memory / saved cache
    @synchronized (ZENFoundContainers) {
        NSString *fast = ZENFoundContainers[gameId];
        if (fast.length > 0 && access(fast.UTF8String, R_OK) == 0) return fast;
    }
    NSString *saved = [[NSUserDefaults standardUserDefaults] stringForKey:[@"ZENSavedContainerV2_" stringByAppendingString:gameId]];
    if (saved.length > 0) {
        if (ZENVerifyContainerMatchesGame(saved, gameId, NO)) return saved;
        [[NSUserDefaults standardUserDefaults] removeObjectForKey:[@"ZENSavedContainerV2_" stringByAppendingString:gameId]];
    }

    // 2. Instant MCM / LSApplicationProxy direct lookup (no directory scan)
    NSString *direct = ZENContainerPathViaCMClass(2, gameId);
    if (!direct.length) {
        Class proxyCls = NSClassFromString(@"LSApplicationProxy");
        SEL proxySel = NSSelectorFromString(@"applicationProxyForIdentifier:");
        if ([proxyCls respondsToSelector:proxySel]) {
            id proxy = ((id (*)(id, SEL, NSString *))objc_msgSend)(proxyCls, proxySel, gameId);
            SEL urlSel = NSSelectorFromString(@"dataContainerURL");
            if ([proxy respondsToSelector:urlSel]) {
                NSURL *u = ((id (*)(id, SEL))objc_msgSend)(proxy, urlSel);
                if ([u isKindOfClass:NSURL.class] && u.path.length) direct = u.path;
            }
        }
    }
    if (direct.length > 0) {
        @synchronized (ZENFoundContainers) { ZENFoundContainers[gameId] = direct; }
        [[NSUserDefaults standardUserDefaults] setObject:direct forKey:[@"ZENSavedContainerV2_" stringByAppendingString:gameId]];
        return direct;
    }

    // 3. Direct Apps root scan if already readable (kexploit / TrollStore / bad_query / cached blobswap)
    NSString *appsRootDirect = @"/private/var/mobile/Containers/Data/Application";
    if (access(appsRootDirect.UTF8String, R_OK) == 0) {
        NSFileManager *fm = NSFileManager.defaultManager;
        NSArray<NSString *> *uuids = [fm contentsOfDirectoryAtPath:appsRootDirect error:nil];
        NSString *fuzzy = nil;
        NSString *avatarProbe = nil;
        int avatarCount = 0;
        for (NSString *u in uuids) {
            if (u.length < 16) continue;
            NSString *cPath = [appsRootDirect stringByAppendingPathComponent:u];
            NSString *metaPath = [cPath stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
            NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:metaPath];
            NSString *ident = [meta[@"MCMMetadataIdentifier"] isKindOfClass:NSString.class] ? meta[@"MCMMetadataIdentifier"] : nil;
            if ([ident isEqualToString:gameId]) {
                @synchronized (ZENFoundContainers) { ZENFoundContainers[gameId] = cPath; }
                [[NSUserDefaults standardUserDefaults] setObject:cPath forKey:[@"ZENSavedContainerV2_" stringByAppendingString:gameId]];
                return cPath;
            }
            NSString *prefPath = [cPath stringByAppendingPathComponent:[NSString stringWithFormat:@"Library/Preferences/%@.plist", gameId]];
            if ([fm fileExistsAtPath:prefPath]) {
                @synchronized (ZENFoundContainers) { ZENFoundContainers[gameId] = cPath; }
                [[NSUserDefaults standardUserDefaults] setObject:cPath forKey:[@"ZENSavedContainerV2_" stringByAppendingString:gameId]];
                return cPath;
            }
            NSString *avPath = [cPath stringByAppendingPathComponent:@"Documents/contentcache/Compulsory/ios/gameassetbundles/avatar"];
            if ([fm fileExistsAtPath:avPath]) {
                avatarCount++;
                if (!avatarProbe) avatarProbe = cPath;
            }
            if (ident.length > 0) {
                NSString *low = ident.lowercaseString;
                if ([low containsString:@"freefire"] && ((wantMax && [low containsString:@"max"]) || (!wantMax && ![low containsString:@"max"]))) {
                    fuzzy = cPath;
                }
            }
        }
        if (fuzzy.length > 0) return fuzzy;
        if (avatarCount == 1 && avatarProbe.length > 0) return avatarProbe;
    }
    @synchronized (ZENFoundContainers) {
        NSString *cached = ZENFoundContainers[gameId];
        if (cached.length > 0) {
            if (ZENVerifyContainerMatchesGame(cached, gameId, NO)) return cached;
            [ZENFoundContainers removeObjectForKey:gameId];
        }
        for (NSString *k in [ZENFoundContainers allKeys]) {
            NSString *low = k.lowercaseString;
            if ([low containsString:@"freefire"] && ((wantMax && [low containsString:@"max"]) || (!wantMax && ![low containsString:@"max"]))) {
                NSString *cand = ZENFoundContainers[k];
                if (cand.length > 0 && FFWorseQueryGrantPath(cand, NO) >= 0) return cand;
            }
        }
    }
    NSString *c = FFWorseQueryDataContainerCandidate(gameId);
    if (c.length > 0) {
        int64_t gh = FFWorseQueryGrantPath(c, NO);
        if (gh >= 0) return c;
        if (debugOut && !(*debugOut).length) {
            NSString *r = FFWorseQueryFailureReason();
            *debugOut = r.length ? r : [NSString stringWithFormat:@"Grant failed (%lld)", (long long)gh];
        }
    }
    c = ZENContainerPathViaCMClass(2, gameId);
    if (c.length > 0) return c;
    c = ZENFindContainerViaCMIterate(gameId, wantMax);
    if (c.length > 0) return c;
    Class wsClass = NSClassFromString(@"LSApplicationWorkspace");
    SEL defSel = NSSelectorFromString(@"defaultWorkspace");
    SEL allSel = NSSelectorFromString(@"allApplications");
    if ([wsClass respondsToSelector:defSel]) {
        id ws = ((id (*)(id, SEL))objc_msgSend)(wsClass, defSel);
        if ([ws respondsToSelector:allSel]) {
            NSArray *apps = ((id (*)(id, SEL))objc_msgSend)(ws, allSel);
            for (id proxy in apps) {
                SEL idSel = NSSelectorFromString(@"applicationIdentifier");
                if (![proxy respondsToSelector:idSel]) continue;
                NSString *appId = ((id (*)(id, SEL))objc_msgSend)(proxy, idSel);
                if (![appId isKindOfClass:NSString.class]) continue;
                NSString *low = appId.lowercaseString;
                if ([low containsString:@"freefire"]) {
                    if (wantMax && ![low containsString:@"max"]) continue;
                    if (!wantMax && [low containsString:@"max"]) continue;
                    NSString *cand = FFWorseQueryDataContainerCandidate(appId);
                    if (cand.length > 0) return cand;
                }
            }
        }
    }
    // Fast directory scan via worse_query / bad_query (5ms instead of 20s inode scan)
    NSString *appsRoot = @"/private/var/mobile/Containers/Data/Application";
    int64_t rootGrant = FFWorseQueryGrantPath(appsRoot, NO);
    if (rootGrant >= 0) {
        NSFileManager *fm = NSFileManager.defaultManager;
        NSArray<NSString *> *uuids = [fm contentsOfDirectoryAtPath:appsRoot error:nil];
        NSString *fuzzyMatch = nil;
        NSString *avatarMatch = nil;
        int avatarCnt = 0;
        for (NSString *uuid in uuids) {
            if (uuid.length < 16) continue;
            NSString *cDir = [appsRoot stringByAppendingPathComponent:uuid];
            NSString *metaPath = [cDir stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
            NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:metaPath];
            NSString *ident = [meta[@"MCMMetadataIdentifier"] isKindOfClass:NSString.class] ? meta[@"MCMMetadataIdentifier"] : nil;
            if ([ident isEqualToString:gameId]) {
                return cDir;
            }
            if (!fuzzyMatch && ident.length > 0) {
                NSString *low = ident.lowercaseString;
                if ([low containsString:@"freefire"] && ((wantMax && [low containsString:@"max"]) || (!wantMax && ![low containsString:@"max"]))) {
                    fuzzyMatch = cDir;
                }
            }
            NSString *prefPath = [cDir stringByAppendingPathComponent:[NSString stringWithFormat:@"Library/Preferences/%@.plist", gameId]];
            if ([fm fileExistsAtPath:prefPath]) {
                return cDir;
            }
            NSString *avPath = [cDir stringByAppendingPathComponent:@"Documents/contentcache/Compulsory/ios/gameassetbundles/avatar"];
            if ([fm fileExistsAtPath:avPath]) {
                avatarCnt++;
                if (!avatarMatch) avatarMatch = cDir;
            }
        }
        if (fuzzyMatch.length > 0) return fuzzyMatch;
        if (avatarCnt == 1 && avatarMatch.length > 0) return avatarMatch;
        if (debugOut && !(*debugOut).length) *debugOut = @"Game not installed";
    } else if (debugOut && !(*debugOut).length) {
        NSString *wqErr = FFWorseQueryFailureReason();
        *debugOut = wqErr.length ? wqErr : @"Container access denied";
    }
    return nil;
}

-(NSString*)targetPathForSubPath:(NSString*)relPath gameMode:(NSString*)mode {
    self.lastTargetError = nil;
    if (!relPath.length) {
        self.lastTargetError = @"Empty target path";
        return nil;
    }
    NSString *clean = relPath;
    if ([clean hasPrefix:@"/"]) clean = [clean substringFromIndex:1];
    
    // Normalize target identifier
    BOOL isMax = [mode isEqualToString:@"FFMAX"];
    NSString *gameId = isMax ? @"com.dts.freefiremax" : @"com.dts.freefireth";
    
    // Strip leading identifier (or any [MHA-C2] prefix before it) if present in relative path
    NSString *subPart = clean;
    NSRange rTh = [subPart rangeOfString:@"com.dts.freefireth/"];
    NSRange rMax = [subPart rangeOfString:@"com.dts.freefiremax/"];
    if (rTh.location != NSNotFound) {
        subPart = [subPart substringFromIndex:NSMaxRange(rTh)];
    } else if (rMax.location != NSNotFound) {
        subPart = [subPart substringFromIndex:NSMaxRange(rMax)];
    } else if ([subPart isEqualToString:@"com.dts.freefireth"] || [subPart isEqualToString:@"com.dts.freefiremax"]) {
        subPart = @"";
    }
    while ([subPart hasPrefix:@"/"]) subPart = [subPart substringFromIndex:1];
    
    // Fast path 1: already readable
    const char *appsRootPath = "/private/var/mobile/Containers/Data/Application";
    if (access(appsRootPath, R_OK) == 0) {
        NSString *findErr = nil;
        NSString *directContainer = ZENFindContainerForMode(gameId, mode, &findErr);
        if (directContainer.length > 0) {
            if (access(directContainer.UTF8String, W_OK) != 0) {
                FFWorseQueryPrepare();
                FFWorseQueryGrantPath(directContainer, NO);
            }
            return [directContainer stringByAppendingPathComponent:subPart];
        }
    }

    // Fast path 2: WQAccess (worse_query on iOS 26-27.3b1, hotd0g on iOS 15-18 & 27.3b2+)
    if (FFWorseQueryPrepare()) {
        NSString *findErr = nil;
        NSString *directContainer = ZENFindContainerForMode(gameId, mode, &findErr);
        if (directContainer.length > 0) {
            int64_t grantHandle = FFWorseQueryGrantPath(directContainer, NO);
            if (grantHandle >= 0 || access(directContainer.UTF8String, W_OK) == 0) {
                return [directContainer stringByAppendingPathComponent:subPart];
            }
        }
    }

    // Fallback 3: explicit carrier error / container grant
    NSString *directCand = FFWorseQueryDataContainerCandidate(gameId);
    if (directCand.length > 0 && FFWorseQueryGrantPath(directCand, NO) >= 0) {
        @synchronized (ZENFoundContainers) { ZENFoundContainers[gameId] = directCand; }
        return [directCand stringByAppendingPathComponent:subPart];
    }
    NSString *reason = FFWorseQueryFailureReason();
    self.lastTargetError = reason.length ? reason : @"Target grant failed";
    return nil;

    if (!FFWorseQuerySupported()) {
        NSString *directCand = ZENContainerPathViaCMClass(2, gameId);
        if (!directCand.length) {
            Class proxyCls = NSClassFromString(@"LSApplicationProxy");
            SEL proxySel = NSSelectorFromString(@"applicationProxyForIdentifier:");
            if ([proxyCls respondsToSelector:proxySel]) {
                id proxy = ((id (*)(id, SEL, NSString *))objc_msgSend)(proxyCls, proxySel, gameId);
                SEL urlSel = NSSelectorFromString(@"dataContainerURL");
                if ([proxy respondsToSelector:urlSel]) {
                    NSURL *u = ((id (*)(id, SEL))objc_msgSend)(proxy, urlSel);
                    if ([u isKindOfClass:NSURL.class] && u.path.length) directCand = u.path;
                }
            }
        }
        if (directCand.length && bs_grant_ok(directCand.UTF8String)) {
            @synchronized (ZENFoundContainers) { ZENFoundContainers[gameId] = directCand; }
            return [directCand stringByAppendingPathComponent:subPart];
        }
        const char *bsErr = bs_last_error();
        self.lastTargetError = (bsErr && bsErr[0])
            ? [NSString stringWithFormat:@"blobswap: %s", bsErr]
            : @"blobswap failed (not readable)";
        return nil;
    }
    if (!FFWorseQueryPrepare()) {
        self.lastTargetError = FFWorseQueryFailureReason();
        return nil;
    }
    NSString *findErr = nil;
    NSString *directContainer = ZENFindContainerForMode(gameId, mode, &findErr);
    if (!directContainer.length) {
        self.lastTargetError = findErr.length ? findErr : @"Game not installed";
        return nil;
    }
    int64_t grantHandle = FFWorseQueryGrantPath(directContainer, NO);
    if (grantHandle < 0) {
        NSString *reason = FFWorseQueryFailureReason();
        self.lastTargetError = reason.length ? reason : [NSString stringWithFormat:@"Grant failed (%lld)", (long long)grantHandle];
        return nil;
    }
    NSString *fullPath = [directContainer stringByAppendingPathComponent:subPart];
    FFWorseQueryGrantPath(fullPath, YES);
    return fullPath;
}

-(NSString*)mcmBase{
    if (FFWorseQuerySupported() && FFWorseQueryPrepare()) {
        NSString *gameId = [self.selectedGameMode isEqualToString:@"FFMAX"] ? @"com.dts.freefiremax" : @"com.dts.freefireth";
        NSString *candidate = ZENFindContainerForMode(gameId, self.selectedGameMode, nil);
        if (candidate.length > 0 && FFWorseQueryGrantPath(candidate, YES) >= 0) {
            return candidate;
        }
    }
    return nil;
}
-(void)sendUsagePing:(NSInteger)secs{
    NSString *sk = [[NSUserDefaults standardUserDefaults] stringForKey:kSavedKey];
    if (!sk.length) sk = ZENGetSessionKey();
    if (!sk.length) return;

    NSString *u = [NSString stringWithFormat:@"%@/api/usage/ping", kServerBase];
    NSURL *url = [NSURL URLWithString:u];
    if (!url) return;

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    req.timeoutInterval = 8.0;
    req.cachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    [req setValue:@"application/json" forHTTPHeaderField:@"Accept"];

    NSString *hwid = ZENGetHWID() ?: @"unknown";
    NSDictionary *body = @{
        @"key": sk,
        @"device": hwid,
        @"model": ZENDeviceModelName() ?: @"",
        @"ios": [UIDevice currentDevice].systemVersion ?: @"",
        @"game_mode": self.selectedGameMode ?: @"FFTH",
        @"seconds": @(MAX(0, secs))
    };

    NSError *jsonError = nil;
    NSData *bodyData = [NSJSONSerialization dataWithJSONObject:body options:0 error:&jsonError];
    if (!bodyData || jsonError) {
        NSLog(@"[ZEN] Usage ping JSON encoding failed: %@", jsonError.localizedDescription ?: @"unknown error");
        return;
    }
    req.HTTPBody = bodyData;

    // Protected backend endpoints validate these session/HMAC headers.
    ZENSignRequest(req, hwid);

    [[ZENSecureSession() dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        if (error) {
            NSLog(@"[ZEN] Usage ping network error: %@", error.localizedDescription);
            return;
        }
        NSInteger status = [response isKindOfClass:NSHTTPURLResponse.class]
            ? ((NSHTTPURLResponse *)response).statusCode : 0;
        if (status < 200 || status >= 300) {
            NSString *detail = data.length
                ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : @"";
            NSLog(@"[ZEN] Usage ping rejected (HTTP %ld): %@", (long)status, detail ?: @"");
        }
    }] resume];
}
-(void)viewDidLoad{
    [super viewDidLoad];_tab=0;self.view.backgroundColor=ZENBg;
    self.selectedGameMode = nil;
    // Clean restart: restore any patch files left over from the previous session so
    // the app always starts with game files clean and every toggle OFF.
    [[self activeSlotKeys] removeAllObjects];
    ZENBeginBootRestoreCleanup();
    [self buildBackground];[self buildUI];[self loadConfig];
    [self zenSyncPendingProfileIfNeeded];
    [self showScreen:ZENScreenHome animated:NO];
    ZENPrewarmContainersAsync();
    [self sendUsagePing:0];
    __weak typeof(self) wself = self;
    [NSTimer scheduledTimerWithTimeInterval:10.0 repeats:YES block:^(NSTimer * _Nonnull t) {
        __strong typeof(wself) s = wself;
        if (!s) { [t invalidate]; return; }
        if ([UIApplication sharedApplication].applicationState == UIApplicationStateActive) {
            [s sendUsagePing:10];
            [ZENConfig fetch:^(ZENConfig *c, NSError *e) {
                if (c) {
                    s->_cfg = c;
                    [s applyOptionLocks];
                    ZENSyncRemoteMedia(c);
                    [s refreshAimNote];
                    [s processNotificationsAndNotice:c];
                    // The dashboard is online-managed. Refresh games, categories and
                    // the open category's functions so dashboard edits reach the app
                    // without an app restart.
                }
                // v2 content endpoints are independent of the legacy config endpoint;
                // refresh them even if the legacy config request failed transiently.
                [s refreshAllOnlineContent];
            }];
        }
    }];
    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationWillEnterForegroundNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification * _Nonnull note) {
        __strong typeof(wself) s = wself;
        if (!s) return;
        [s loadConfig];
    }];
    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidEnterBackgroundNotification object:nil queue:[NSOperationQueue mainQueue] usingBlock:^(NSNotification * _Nonnull note) {
        __strong typeof(wself) s = wself;
        if (!s) return;
        [s sendUsagePing:5];
        __block UIBackgroundTaskIdentifier bgTask = [[UIApplication sharedApplication] beginBackgroundTaskWithExpirationHandler:^{
            if (bgTask != UIBackgroundTaskInvalid) {
                [[UIApplication sharedApplication] endBackgroundTask:bgTask];
                bgTask = UIBackgroundTaskInvalid;
            }
        }];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(12.0 * NSEC_PER_SEC)), dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
            [ZENConfig fetch:^(ZENConfig *c, NSError *e) {
                if (c) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        [s processNotificationsAndNotice:c];
                        if (bgTask != UIBackgroundTaskInvalid) {
                            [[UIApplication sharedApplication] endBackgroundTask:bgTask];
                            bgTask = UIBackgroundTaskInvalid;
                        }
                    });
                } else if (bgTask != UIBackgroundTaskInvalid) {
                    [[UIApplication sharedApplication] endBackgroundTask:bgTask];
                    bgTask = UIBackgroundTaskInvalid;
                }
            }];
        });
    }];
}
-(void)showGameModeSelection {
    [self showGameModeSelectionWithInitialTab:0];
}
-(void)showGameModeSelectionWithInitialTab:(NSInteger)initialTab{
    if (_modeOverlay && _modeOverlay.superview) {
        UIButton *targetBtn = (UIButton*)[_modeOverlay viewWithTag:(initialTab == 1 ? 502 : 501)];
        if (targetBtn) [self modeNavTabTap:targetBtn];
        return;
    }
    
    UIView *overlay = [[UIView alloc] initWithFrame:self.view.bounds];
    overlay.backgroundColor=[ZENTheme black05];
    overlay.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    _modeOverlay = overlay;
    
    ZENAddModernBackground(overlay);
    
    // Type Container View
    UIView *typeView = [UIView new];
    typeView.translatesAutoresizingMaskIntoConstraints = NO;
    _typeContainer = typeView;
    [overlay addSubview:typeView];
    
    UIImageView *modeLogo = [UIImageView new]; modeLogo.translatesAutoresizingMaskIntoConstraints = NO;
    modeLogo.contentMode = UIViewContentModeScaleAspectFill;
    modeLogo.layer.cornerRadius = 26; modeLogo.layer.masksToBounds = YES;
    modeLogo.layer.borderWidth = 1.5; modeLogo.layer.borderColor = [ZENRed colorWithAlphaComponent:0.8].CGColor;
    modeLogo.image=ZENLogoImage();
    [typeView addSubview:modeLogo];

    UILabel*brand=[UILabel new];brand.translatesAutoresizingMaskIntoConstraints=NO;
    NSMutableAttributedString*bAtt=[[NSMutableAttributedString alloc]initWithString:@"ZEN"];
    [bAtt addAttribute:NSForegroundColorAttributeName value:[ZENTheme silverHi] range:NSMakeRange(0,bAtt.length)];
    [bAtt addAttribute:NSFontAttributeName value:[UIFont systemFontOfSize:23 weight:UIFontWeightBlack] range:NSMakeRange(0,bAtt.length)];
    [bAtt addAttribute:NSKernAttributeName value:@2.6 range:NSMakeRange(0,bAtt.length)];
    brand.attributedText=bAtt;
    brand.textAlignment = NSTextAlignmentCenter;
    brand.layer.shadowColor = ZENRed.CGColor; brand.layer.shadowRadius = 10; brand.layer.shadowOpacity = 0.85; brand.layer.shadowOffset = CGSizeZero;
    [typeView addSubview:brand];
    
    UILabel *headerSub = [UILabel new];
    headerSub.translatesAutoresizingMaskIntoConstraints = NO;
    headerSub.text = @"TARGET GAME EDITION";
    headerSub.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightBold];
    headerSub.textColor = [ZENTheme silverMid];
    headerSub.textAlignment = NSTextAlignmentCenter;
    [typeView addSubview:headerSub];
    
    UIView *modePanel = [UIView new]; modePanel.translatesAutoresizingMaskIntoConstraints = NO;
    modePanel.backgroundColor=[ZENTheme black12];
    modePanel.layer.cornerRadius = 24;
    modePanel.layer.borderWidth = 1.1;
    modePanel.layer.borderColor = [ZENRed colorWithAlphaComponent:0.42].CGColor;
    modePanel.layer.shadowColor = ZENRed.CGColor; modePanel.layer.shadowRadius = 20; modePanel.layer.shadowOpacity = 0.30; modePanel.layer.shadowOffset = CGSizeZero;
    [typeView addSubview:modePanel];

    UILabel *titleLbl = [UILabel new];
    titleLbl.translatesAutoresizingMaskIntoConstraints = NO;
    titleLbl.text = @"SELECT YOUR INSTALLED CLIENT";
    titleLbl.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightBold];
    titleLbl.textColor=[ZENTheme silverMid];
    titleLbl.textAlignment = NSTextAlignmentCenter;
    [modePanel addSubview:titleLbl];
    
    UIButton *btnNormal = [UIButton buttonWithType:UIButtonTypeCustom];
    btnNormal.translatesAutoresizingMaskIntoConstraints = NO;
    btnNormal.backgroundColor=[ZENTheme glassFillHi];
    btnNormal.layer.cornerRadius = 18;
    btnNormal.layer.borderWidth = 1.3;
    btnNormal.layer.borderColor = [[ZENTheme success] colorWithAlphaComponent:0.55].CGColor;
    btnNormal.tag = 100;
    [btnNormal addTarget:self action:@selector(selectGameModeTap:) forControlEvents:UIControlEventTouchUpInside];
    [modePanel addSubview:btnNormal];

    UIView *normAccent = [UIView new]; normAccent.translatesAutoresizingMaskIntoConstraints = NO; normAccent.userInteractionEnabled = NO;
    normAccent.backgroundColor = ZENGreen; normAccent.layer.cornerRadius = 2;
    [btnNormal addSubview:normAccent];
    
    UIImageView *normChev = [UIImageView new]; normChev.translatesAutoresizingMaskIntoConstraints = NO;
    normChev.image = [UIImage systemImageNamed:@"chevron.right.circle.fill"];
    normChev.tintColor = ZENGreen; normChev.userInteractionEnabled = NO;
    [btnNormal addSubview:normChev];

    UILabel *lblNormalTitle = [UILabel new];
    lblNormalTitle.translatesAutoresizingMaskIntoConstraints = NO;
    lblNormalTitle.text = @"FREE FIRE NORMAL";
    lblNormalTitle.font = [UIFont systemFontOfSize:17.5 weight:UIFontWeightBlack];
    lblNormalTitle.textColor=[ZENTheme silverHi];
    [btnNormal addSubview:lblNormalTitle];
    
    UIButton *btnMax = [UIButton buttonWithType:UIButtonTypeCustom];
    btnMax.translatesAutoresizingMaskIntoConstraints = NO;
    btnMax.backgroundColor=[ZENTheme glassFillHi];
    btnMax.layer.cornerRadius = 18;
    btnMax.layer.borderWidth = 1.4;
    btnMax.layer.borderColor = [ZENRed colorWithAlphaComponent:0.85].CGColor;
    btnMax.tag = 200;
    [btnMax addTarget:self action:@selector(selectGameModeTap:) forControlEvents:UIControlEventTouchUpInside];
    [modePanel addSubview:btnMax];

    UIView *maxAccent = [UIView new]; maxAccent.translatesAutoresizingMaskIntoConstraints = NO; maxAccent.userInteractionEnabled = NO;
    maxAccent.backgroundColor = ZENRed; maxAccent.layer.cornerRadius = 2;
    [btnMax addSubview:maxAccent];

    UIImageView *maxChev = [UIImageView new]; maxChev.translatesAutoresizingMaskIntoConstraints = NO;
    maxChev.image = [UIImage systemImageNamed:@"chevron.right.circle.fill"];
    maxChev.tintColor = ZENRed; maxChev.userInteractionEnabled = NO;
    [btnMax addSubview:maxChev];
    
    UILabel *lblMaxTitle = [UILabel new];
    lblMaxTitle.translatesAutoresizingMaskIntoConstraints = NO;
    lblMaxTitle.text = @"FREE FIRE MAX";
    lblMaxTitle.font = [UIFont systemFontOfSize:17.5 weight:UIFontWeightBlack];
    lblMaxTitle.textColor=[ZENTheme silverHi];
    [btnMax addSubview:lblMaxTitle];
    
    [NSLayoutConstraint activateConstraints:@[
        [typeView.topAnchor constraintEqualToAnchor:overlay.topAnchor],
        [typeView.leadingAnchor constraintEqualToAnchor:overlay.leadingAnchor],
        [typeView.trailingAnchor constraintEqualToAnchor:overlay.trailingAnchor],
        [typeView.bottomAnchor constraintEqualToAnchor:overlay.bottomAnchor constant:-80],

        [modeLogo.topAnchor constraintEqualToAnchor:typeView.safeAreaLayoutGuide.topAnchor constant:26],
        [modeLogo.centerXAnchor constraintEqualToAnchor:typeView.centerXAnchor],
        [modeLogo.widthAnchor constraintEqualToConstant:52],
        [modeLogo.heightAnchor constraintEqualToConstant:52],
        
        [brand.topAnchor constraintEqualToAnchor:modeLogo.bottomAnchor constant:12],
        [brand.centerXAnchor constraintEqualToAnchor:typeView.centerXAnchor],
        
        [headerSub.topAnchor constraintEqualToAnchor:brand.bottomAnchor constant:6],
        [headerSub.centerXAnchor constraintEqualToAnchor:typeView.centerXAnchor],

        [modePanel.topAnchor constraintEqualToAnchor:headerSub.bottomAnchor constant:26],
        [modePanel.leadingAnchor constraintEqualToAnchor:typeView.leadingAnchor constant:20],
        [modePanel.trailingAnchor constraintEqualToAnchor:typeView.trailingAnchor constant:-20],
        
        [titleLbl.topAnchor constraintEqualToAnchor:modePanel.topAnchor constant:20],
        [titleLbl.centerXAnchor constraintEqualToAnchor:modePanel.centerXAnchor],
        
        [btnNormal.topAnchor constraintEqualToAnchor:titleLbl.bottomAnchor constant:18],
        [btnNormal.leadingAnchor constraintEqualToAnchor:modePanel.leadingAnchor constant:16],
        [btnNormal.trailingAnchor constraintEqualToAnchor:modePanel.trailingAnchor constant:-16],
        [btnNormal.heightAnchor constraintEqualToConstant:82],

        [normAccent.leadingAnchor constraintEqualToAnchor:btnNormal.leadingAnchor constant:12],
        [normAccent.centerYAnchor constraintEqualToAnchor:btnNormal.centerYAnchor],
        [normAccent.widthAnchor constraintEqualToConstant:4],
        [normAccent.heightAnchor constraintEqualToConstant:44],
        
        [lblNormalTitle.leadingAnchor constraintEqualToAnchor:normAccent.trailingAnchor constant:16],
        [lblNormalTitle.centerYAnchor constraintEqualToAnchor:btnNormal.centerYAnchor],
        [normChev.trailingAnchor constraintEqualToAnchor:btnNormal.trailingAnchor constant:-16],
        [normChev.centerYAnchor constraintEqualToAnchor:btnNormal.centerYAnchor],
        [normChev.widthAnchor constraintEqualToConstant:24],
        [normChev.heightAnchor constraintEqualToConstant:24],
        
        [btnMax.topAnchor constraintEqualToAnchor:btnNormal.bottomAnchor constant:14],
        [btnMax.leadingAnchor constraintEqualToAnchor:modePanel.leadingAnchor constant:16],
        [btnMax.trailingAnchor constraintEqualToAnchor:modePanel.trailingAnchor constant:-16],
        [btnMax.heightAnchor constraintEqualToConstant:76],
        [btnMax.bottomAnchor constraintEqualToAnchor:modePanel.bottomAnchor constant:-20],

        [maxAccent.leadingAnchor constraintEqualToAnchor:btnMax.leadingAnchor constant:12],
        [maxAccent.centerYAnchor constraintEqualToAnchor:btnMax.centerYAnchor],
        [maxAccent.widthAnchor constraintEqualToConstant:4],
        [maxAccent.heightAnchor constraintEqualToConstant:42],
        
        [lblMaxTitle.leadingAnchor constraintEqualToAnchor:maxAccent.trailingAnchor constant:16],
        [lblMaxTitle.centerYAnchor constraintEqualToAnchor:btnMax.centerYAnchor],
        [maxChev.trailingAnchor constraintEqualToAnchor:btnMax.trailingAnchor constant:-16],
        [maxChev.centerYAnchor constraintEqualToAnchor:btnMax.centerYAnchor],
        [maxChev.widthAnchor constraintEqualToConstant:24],
        [maxChev.heightAnchor constraintEqualToConstant:24],
    ]];
    
    // Account view & bottom Type/Account bar removed — direct Type selection only
    
    ZENAddFallingParticles(overlay);
    
    overlay.alpha = 0;
    [self.view addSubview:overlay];
    [UIView animateWithDuration:0.35 animations:^{
        overlay.alpha = 1.0;
    }];
}

-(void)modeNavTabTap:(UIButton*)btn {
    UIButton *typeBtn = (UIButton*)[_modeOverlay viewWithTag:501];
    UIButton *accountBtn = (UIButton*)[_modeOverlay viewWithTag:502];
    
    [UIView animateWithDuration:0.25 delay:0 usingSpringWithDamping:0.75 initialSpringVelocity:0.5 options:0 animations:^{
        if (btn.tag == 501) {
            self->_typeContainer.hidden = NO;
            self->_accountContainer.hidden = YES;
            
            typeBtn.backgroundColor = [ZENTheme silver];
            typeBtn.layer.cornerRadius = 18;
            typeBtn.transform = CGAffineTransformMakeScale(1.02, 1.02);
            [typeBtn setTitleColor:[ZENTheme black05] forState:0];
            
            accountBtn.backgroundColor = UIColor.clearColor;
            accountBtn.transform = CGAffineTransformIdentity;
            [accountBtn setTitleColor:[ZENTheme silverMid] forState:0];
        } else {
            self->_typeContainer.hidden = YES;
            self->_accountContainer.hidden = NO;
            
            accountBtn.backgroundColor = [ZENTheme glassFillHi];
            accountBtn.layer.cornerRadius = 18;
            accountBtn.transform = CGAffineTransformMakeScale(1.02, 1.02);
            [accountBtn setTitleColor:[ZENTheme silverHi] forState:0];
            
            typeBtn.backgroundColor = UIColor.clearColor;
            typeBtn.transform = CGAffineTransformIdentity;
            [typeBtn setTitleColor:[ZENTheme silverMid] forState:0];
        }
    } completion:nil];
}

-(UILabel*)zenSectionLabel:(NSString*)text {
    UILabel *l = [UILabel new];
    l.translatesAutoresizingMaskIntoConstraints = NO;
    l.text = text;
    l.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightBold];
    l.textColor = [ZENTheme silverMute];
    return l;
}

-(UIButton*)zenActionButton:(NSString*)title icon:(NSString*)icon style:(NSInteger)style {
    UIButton *btn = [UIButton buttonWithType:UIButtonTypeCustom];
    btn.translatesAutoresizingMaskIntoConstraints = NO;
    btn.layer.cornerRadius = 16;
    btn.layer.borderWidth = 1.1;

    UIImageView *iv = [UIImageView new];
    iv.translatesAutoresizingMaskIntoConstraints = NO;
    iv.image = [UIImage systemImageNamed:icon];
    iv.contentMode = UIViewContentModeScaleAspectFit;

    UILabel *tl = [UILabel new];
    tl.translatesAutoresizingMaskIntoConstraints = NO;
    tl.text = title;
    tl.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightBlack];
    tl.textAlignment = NSTextAlignmentCenter;

    UIStackView *row = [[UIStackView alloc] initWithArrangedSubviews:@[iv, tl]];
    row.translatesAutoresizingMaskIntoConstraints = NO;
    row.axis = UILayoutConstraintAxisHorizontal;
    row.spacing = 9;
    row.alignment = UIStackViewAlignmentCenter;
    row.userInteractionEnabled = NO;
    [btn addSubview:row];

    [iv.widthAnchor constraintEqualToConstant:18].active = YES;
    [iv.heightAnchor constraintEqualToConstant:18].active = YES;
    [row.centerXAnchor constraintEqualToAnchor:btn.centerXAnchor].active = YES;
    [row.centerYAnchor constraintEqualToAnchor:btn.centerYAnchor].active = YES;
    [row.leadingAnchor constraintGreaterThanOrEqualToAnchor:btn.leadingAnchor constant:14].active = YES;
    [row.trailingAnchor constraintLessThanOrEqualToAnchor:btn.trailingAnchor constant:-14].active = YES;

    if (style == 0) {
        // Primary silver action
        btn.backgroundColor = [ZENTheme silver];
        btn.layer.borderColor = [ZENTheme silverHi].CGColor;
        iv.tintColor = [ZENTheme onAccent];
        tl.textColor = [ZENTheme onAccent];
    } else if (style == 2) {
        // Destructive outline
        btn.backgroundColor = [ZENTheme dangerDim];
        btn.layer.borderColor = [[ZENTheme danger] colorWithAlphaComponent:0.60].CGColor;
        iv.tintColor = [ZENTheme danger];
        tl.textColor = [ZENTheme danger];
    } else {
        // Glass secondary
        btn.backgroundColor = [ZENTheme glassFillHi];
        btn.layer.borderColor = [ZENTheme hairlineStrong].CGColor;
        iv.tintColor = [ZENTheme silverHi];
        tl.textColor = [ZENTheme silverHi];
    }
    return btn;
}

// ── Profile persistence (local cache + online sync: Key → Profile → Device → HWID) ──
-(NSString*)zenProfileName {
    NSString *n = [[NSUserDefaults standardUserDefaults] stringForKey:@"zen_profile_name"];
    return n.length ? n : @"Shafay";
}
-(void)zenSyncPendingProfileIfNeeded {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    if (![ud boolForKey:@"zen_profile_sync_pending"]) return;
    NSString *name = ZENProfileNameLocal();
    if (!name.length) return;
    ZENProfileSyncOnline(name, ZENProfileAvatarData(), nil);
}
-(NSString*)zenProfileAvatarPath {
    return ZENProfileAvatarPath();
}
-(UIImage*)zenProfileAvatarImage {
    NSString *p = [self zenProfileAvatarPath];
    UIImage *img = [UIImage imageWithContentsOfFile:p];
    return img;
}
-(void)copyDeviceIDTap {
    NSString *hwid = ZENGetHWID();
    if (hwid.length) {
        [UIPasteboard generalPasteboard].string = hwid;
        [self showZenHUD:@"Device ID Copied"];
    }
}

#pragma mark - Detail page navigation

-(void)pushDetail:(UIView*)page title:(NSString*)title {
    for (UIView *v in [_detailHost.subviews copy]) [v removeFromSuperview];
    page.translatesAutoresizingMaskIntoConstraints = NO;
    [_detailHost addSubview:page];
    [NSLayoutConstraint activateConstraints:@[
        [page.topAnchor constraintEqualToAnchor:_detailHost.topAnchor],
        [page.bottomAnchor constraintEqualToAnchor:_detailHost.bottomAnchor],
        [page.leadingAnchor constraintEqualToAnchor:_detailHost.leadingAnchor],
        [page.trailingAnchor constraintEqualToAnchor:_detailHost.trailingAnchor],
    ]];
    _detailTitle.text = title ?: @"";
    _detailView.hidden = NO;
    _detailView.alpha = 0;
    [self.view bringSubviewToFront:_detailView];
    [UIView animateWithDuration:0.24 delay:0 options:UIViewAnimationOptionCurveEaseOut animations:^{
        self->_detailView.alpha = 1;
    } completion:nil];
}
-(void)closeDetail {
    [UIView animateWithDuration:0.18 animations:^{ self->_detailView.alpha = 0; }
                     completion:^(BOOL f){
        self->_detailView.hidden = YES;
        self->_detailView.alpha = 1;
    }];
}

#pragma mark - Themed confirmation dialog

-(void)zenConfirmTitle:(NSString*)title message:(NSString*)message confirm:(NSString*)confirm
                danger:(BOOL)danger onConfirm:(void(^)(void))block {
    UIView *bg = [[UIView alloc] initWithFrame:self.view.bounds];
    bg.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    bg.backgroundColor = [UIColor colorWithWhite:0 alpha:0.72];
    bg.alpha = 0;

    UIView *card = [UIView new];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [ZENTheme black12];
    card.layer.cornerRadius = 22;
    card.layer.borderWidth = 1.2;
    card.layer.borderColor = [ZENTheme hairlineStrong].CGColor;
    [bg addSubview:card];

    UILabel *t = [UILabel new]; t.translatesAutoresizingMaskIntoConstraints = NO;
    t.text = title; t.font = [UIFont systemFontOfSize:16 weight:UIFontWeightBlack];
    t.textColor = [ZENTheme silverHi]; t.textAlignment = NSTextAlignmentCenter;
    t.numberOfLines = 0;
    [card addSubview:t];

    UILabel *m = [UILabel new]; m.translatesAutoresizingMaskIntoConstraints = NO;
    m.text = message; m.font = [ZENTheme bodyFont]; m.textColor = [ZENTheme silverMid];
    m.textAlignment = NSTextAlignmentCenter; m.numberOfLines = 0;
    [card addSubview:m];

    UIButton *cancel = [UIButton buttonWithType:UIButtonTypeCustom];
    cancel.translatesAutoresizingMaskIntoConstraints = NO;
    [cancel setTitle:@"CANCEL" forState:0];
    cancel.titleLabel.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightBlack];
    [cancel setTitleColor:[ZENTheme silverHi] forState:0];
    cancel.backgroundColor = [ZENTheme glassFillHi];
    cancel.layer.cornerRadius = 14;
    cancel.layer.borderWidth = 1; cancel.layer.borderColor = [ZENTheme hairlineStrong].CGColor;
    [card addSubview:cancel];

    UIButton *ok = [UIButton buttonWithType:UIButtonTypeCustom];
    ok.translatesAutoresizingMaskIntoConstraints = NO;
    [ok setTitle:confirm forState:0];
    ok.titleLabel.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightBlack];
    ok.layer.cornerRadius = 14;
    if (danger) {
        [ok setTitleColor:[ZENTheme danger] forState:0];
        ok.backgroundColor = [ZENTheme dangerDim];
        ok.layer.borderWidth = 1; ok.layer.borderColor = [[ZENTheme danger] colorWithAlphaComponent:0.6].CGColor;
    } else {
        [ok setTitleColor:[ZENTheme onAccent] forState:0];
        ok.backgroundColor = [ZENTheme silver];
    }
    [card addSubview:ok];

    [NSLayoutConstraint activateConstraints:@[
        [card.centerXAnchor constraintEqualToAnchor:bg.centerXAnchor],
        [card.centerYAnchor constraintEqualToAnchor:bg.centerYAnchor],
        [card.widthAnchor constraintEqualToConstant:310],
        [t.topAnchor constraintEqualToAnchor:card.topAnchor constant:20],
        [t.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:18],
        [t.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-18],
        [m.topAnchor constraintEqualToAnchor:t.bottomAnchor constant:10],
        [m.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:20],
        [m.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-20],
        [cancel.topAnchor constraintEqualToAnchor:m.bottomAnchor constant:20],
        [cancel.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [cancel.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-16],
        [cancel.heightAnchor constraintEqualToConstant:48],
        [ok.topAnchor constraintEqualToAnchor:cancel.topAnchor],
        [ok.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [ok.bottomAnchor constraintEqualToAnchor:cancel.bottomAnchor],
        [ok.heightAnchor constraintEqualToConstant:48],
        [ok.leadingAnchor constraintEqualToAnchor:cancel.trailingAnchor constant:12],
        [cancel.widthAnchor constraintEqualToAnchor:ok.widthAnchor],
    ]];

    [self.view addSubview:bg];
    [UIView animateWithDuration:0.22 animations:^{ bg.alpha = 1; }];

    __weak UIView *wbg = bg;
    [cancel addTarget:self action:@selector(zenDismissConfirm:) forControlEvents:UIControlEventTouchUpInside];
    objc_setAssociatedObject(cancel, "zen_bg", bg, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    [ok addTarget:self action:@selector(zenConfirmOK:) forControlEvents:UIControlEventTouchUpInside];
    objc_setAssociatedObject(ok, "zen_bg", bg, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(ok, "zen_block", block, OBJC_ASSOCIATION_COPY_NONATOMIC);
    (void)wbg;
}
-(void)zenDismissConfirm:(UIButton*)sender {
    UIView *bg = objc_getAssociatedObject(sender, "zen_bg");
    [UIView animateWithDuration:0.18 animations:^{ bg.alpha = 0; } completion:^(BOOL f){ [bg removeFromSuperview]; }];
}
-(void)zenConfirmOK:(UIButton*)sender {
    UIView *bg = objc_getAssociatedObject(sender, "zen_bg");
    void(^block)(void) = (void(^)(void))objc_getAssociatedObject(sender, "zen_block");
    [UIView animateWithDuration:0.18 animations:^{ bg.alpha = 0; } completion:^(BOOL f){
        [bg removeFromSuperview];
        if (block) block();
    }];
}
-(void)zenSignOutConfirm {
    [self zenConfirmTitle:@"SIGN OUT?"
                  message:@"This signs out and removes the saved key from this device."
                  confirm:@"SIGN OUT" danger:YES onConfirm:^{
        [self logoutTap];
    }];
}
-(void)zenResetKeyConfirm {
    [self zenConfirmTitle:@"RESET MY KEY?"
                  message:@"This clears the device / HWID binding so the key can be activated on this device again. Your key stays valid."
                  confirm:@"RESET KEY" danger:YES onConfirm:^{
        [self performResetKey];
    }];
}

#pragma mark - Account navigation cards

-(UIButton*)zenAccountCardWithIcon:(NSString*)icon title:(NSString*)title subtitle:(NSString*)subtitle tag:(NSInteger)tag {
    UIButton *card = [UIButton buttonWithType:UIButtonTypeCustom];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [ZENTheme black12];
    card.layer.cornerRadius = 18;
    card.layer.borderWidth = 1.0;
    card.layer.borderColor = [ZENTheme hairline].CGColor;
    card.tag = tag;
    [card addTarget:self action:@selector(accountNavTap:) forControlEvents:UIControlEventTouchUpInside];

    UIImageView *ic = [UIImageView new];
    ic.translatesAutoresizingMaskIntoConstraints = NO;
    ic.tag = 7780;
    ic.image = [UIImage systemImageNamed:icon];
    ic.tintColor = [ZENTheme silver];
    ic.contentMode = UIViewContentModeScaleAspectFit;
    ic.backgroundColor = [ZENTheme glassFillHi];
    ic.layer.cornerRadius = 13;
    [card addSubview:ic];

    UILabel *tl = [UILabel new]; tl.translatesAutoresizingMaskIntoConstraints = NO;
    tl.text = title; tl.font = [ZENTheme cardTitleFont]; tl.textColor = [ZENTheme silverHi];
    [card addSubview:tl];

    UILabel *sl = [UILabel new]; sl.translatesAutoresizingMaskIntoConstraints = NO;
    sl.text = subtitle; sl.font = [ZENTheme captionFont]; sl.textColor = [ZENTheme silverMute];
    sl.numberOfLines = 1; sl.adjustsFontSizeToFitWidth = YES; sl.minimumScaleFactor = 0.75;
    [card addSubview:sl];

    UIImageView *ch = [UIImageView new]; ch.translatesAutoresizingMaskIntoConstraints = NO;
    ch.image = [UIImage systemImageNamed:@"chevron.right"]; ch.tintColor = [ZENTheme silverMute];
    ch.contentMode = UIViewContentModeScaleAspectFit;
    [card addSubview:ch];

    [NSLayoutConstraint activateConstraints:@[
        [ic.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:14],
        [ic.centerYAnchor constraintEqualToAnchor:card.centerYAnchor],
        [ic.widthAnchor constraintEqualToConstant:44], [ic.heightAnchor constraintEqualToConstant:44],
        [tl.leadingAnchor constraintEqualToAnchor:ic.trailingAnchor constant:13],
        [tl.topAnchor constraintEqualToAnchor:card.topAnchor constant:16],
        [tl.trailingAnchor constraintLessThanOrEqualToAnchor:ch.leadingAnchor constant:-8],
        [sl.leadingAnchor constraintEqualToAnchor:tl.leadingAnchor],
        [sl.topAnchor constraintEqualToAnchor:tl.bottomAnchor constant:3],
        [sl.trailingAnchor constraintLessThanOrEqualToAnchor:ch.leadingAnchor constant:-8],
        [ch.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [ch.centerYAnchor constraintEqualToAnchor:card.centerYAnchor],
        [ch.widthAnchor constraintEqualToConstant:15], [ch.heightAnchor constraintEqualToConstant:15],
        [card.heightAnchor constraintEqualToConstant:74],
    ]];
    return card;
}

-(void)accountNavTap:(UIButton*)b {
    if (b.tag == 0) [self pushDetail:[self buildProfilePage] title:@"Profile"];
    else if (b.tag == 1) [self pushDetail:[self buildLicensePage] title:@"License"];
    else [self pushDetail:[self buildDevicePage] title:@"Device"];
}

-(UIView*)buildAccountView {
    UIScrollView *sv = [UIScrollView new];
    sv.translatesAutoresizingMaskIntoConstraints = NO;
    sv.showsVerticalScrollIndicator = NO;
    sv.alwaysBounceVertical = YES;

    UIView *content = [UIView new];
    content.translatesAutoresizingMaskIntoConstraints = NO;
    [sv addSubview:content];

    UILabel *big = [UILabel new]; big.translatesAutoresizingMaskIntoConstraints = NO;
    big.text = @"Account"; big.font = [UIFont systemFontOfSize:30 weight:UIFontWeightHeavy];
    big.textColor = [ZENTheme silverHi];
    [content addSubview:big];

    UILabel *sub = [UILabel new]; sub.translatesAutoresizingMaskIntoConstraints = NO;
    sub.text = @"Profile · License · Device"; sub.font = [ZENTheme bodyFont]; sub.textColor = [ZENTheme silverMute];
    [content addSubview:sub];

    NSString *key = [[NSUserDefaults standardUserDefaults] stringForKey:kSavedKey] ?: @"";
    NSString *tierRawAcc = [[NSUserDefaults standardUserDefaults] stringForKey:kKeyTier] ?: @"premium";
    NSString *tier = tierRawAcc.uppercaseString;
    NSString *maskedKey = key.length > 10 ? [NSString stringWithFormat:@"%@…%@", [key substringToIndex:6], [key substringFromIndex:key.length-4]] : (key.length ? key : @"No key");
    NSString *exp = [[NSUserDefaults standardUserDefaults] stringForKey:kKeyExpiresAt] ?: @"PERMANENT";

    UIButton *pCard = [self zenAccountCardWithIcon:@"person.crop.circle.fill" title:@"Profile"
                                          subtitle:[NSString stringWithFormat:@"%@ · %@", [self zenProfileName], tier] tag:0];
    UIImage *avImg0 = [self zenProfileAvatarImage];
    UIImageView *pIcon = (UIImageView*)[pCard viewWithTag:7780];
    if ([pIcon isKindOfClass:UIImageView.class]) {
        pIcon.tag = 7781;
        if (avImg0) {
            pIcon.image = avImg0;
            pIcon.contentMode = UIViewContentModeScaleAspectFill;
            pIcon.clipsToBounds = YES;
        }
    }
    for (UIView *v in pCard.subviews) {
        if ([v isKindOfClass:UILabel.class]) { v.tag = 7782; break; }
    }
    [content addSubview:pCard];

    UIButton *lCard = [self zenAccountCardWithIcon:@"key.fill" title:@"License"
                                          subtitle:[NSString stringWithFormat:@"%@ · %@", tier, exp] tag:1];
    [content addSubview:lCard];

    NSString *devSub = [NSString stringWithFormat:@"%@ · iOS %@", [UIDevice currentDevice].model, [UIDevice currentDevice].systemVersion];
    UIButton *dCard = [self zenAccountCardWithIcon:@"iphone" title:@"Device" subtitle:devSub tag:2];
    [content addSubview:dCard];

    UILabel *actLbl = [self zenSectionLabel:@"ACTIONS"];
    [content addSubview:actLbl];

    UIButton *changeBtn = [self zenActionButton:@"CHANGE LICENSE KEY" icon:@"key.icloud.fill" style:0];
    [changeBtn addTarget:self action:@selector(changeKeyTap) forControlEvents:UIControlEventTouchUpInside];
    [content addSubview:changeBtn];

    UIButton *signBtn = [self zenActionButton:@"SIGN OUT" icon:@"arrow.right.square.fill" style:2];
    [signBtn addTarget:self action:@selector(zenSignOutConfirm) forControlEvents:UIControlEventTouchUpInside];
    [content addSubview:signBtn];

    UILabel *dev = [UILabel new]; dev.translatesAutoresizingMaskIntoConstraints = NO;
    dev.text = @"DEVELOPER · SHAFAY"; dev.font = [UIFont monospacedSystemFontOfSize:9.5 weight:UIFontWeightBold];
    dev.textColor = [ZENTheme silverMute]; dev.textAlignment = NSTextAlignmentCenter;
    [content addSubview:dev];

    [NSLayoutConstraint activateConstraints:@[
        [content.topAnchor constraintEqualToAnchor:sv.topAnchor],
        [content.bottomAnchor constraintEqualToAnchor:sv.bottomAnchor],
        [content.leadingAnchor constraintEqualToAnchor:sv.leadingAnchor],
        [content.trailingAnchor constraintEqualToAnchor:sv.trailingAnchor],
        [content.widthAnchor constraintEqualToAnchor:sv.widthAnchor],

        [big.topAnchor constraintEqualToAnchor:content.topAnchor constant:14],
        [big.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:2],
        [sub.topAnchor constraintEqualToAnchor:big.bottomAnchor constant:4],
        [sub.leadingAnchor constraintEqualToAnchor:big.leadingAnchor],

        [pCard.topAnchor constraintEqualToAnchor:sub.bottomAnchor constant:18],
        [pCard.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [pCard.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        [lCard.topAnchor constraintEqualToAnchor:pCard.bottomAnchor constant:12],
        [lCard.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [lCard.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        [dCard.topAnchor constraintEqualToAnchor:lCard.bottomAnchor constant:12],
        [dCard.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [dCard.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],

        [actLbl.topAnchor constraintEqualToAnchor:dCard.bottomAnchor constant:22],
        [actLbl.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:4],
        [changeBtn.topAnchor constraintEqualToAnchor:actLbl.bottomAnchor constant:8],
        [changeBtn.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [changeBtn.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        [changeBtn.heightAnchor constraintEqualToConstant:52],
        [signBtn.topAnchor constraintEqualToAnchor:changeBtn.bottomAnchor constant:12],
        [signBtn.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [signBtn.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        [signBtn.heightAnchor constraintEqualToConstant:52],

        [dev.topAnchor constraintEqualToAnchor:signBtn.bottomAnchor constant:22],
        [dev.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [dev.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        [dev.bottomAnchor constraintEqualToAnchor:content.bottomAnchor constant:-18],
    ]];

    return sv;
}

#pragma mark - Profile page

-(void)editProfileName {
    UIAlertController *a = [UIAlertController alertControllerWithTitle:@"EDIT NAME"
                                                               message:@"Choose the name shown on your profile."
                                                        preferredStyle:UIAlertControllerStyleAlert];
    [a addTextFieldWithConfigurationHandler:^(UITextField *tf){
        tf.text = [self zenProfileName];
        tf.autocapitalizationType = UITextAutocapitalizationTypeWords;
        tf.textColor = [ZENTheme silverHi];
        tf.keyboardAppearance = UIKeyboardAppearanceDark;
    }];
    [a addAction:[UIAlertAction actionWithTitle:@"CANCEL" style:UIAlertActionStyleCancel handler:nil]];
    __weak ZENMainVC *ws = self;
    [a addAction:[UIAlertAction actionWithTitle:@"SAVE" style:UIAlertActionStyleDefault handler:^(UIAlertAction *act){
        __strong ZENMainVC *sv = ws; if (!sv) return;
        NSString *v = [a.textFields.firstObject.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (v.length) {
            [[NSUserDefaults standardUserDefaults] setObject:v forKey:@"zen_profile_name"];
            [[NSUserDefaults standardUserDefaults] synchronize];
            UILabel *nm = (UILabel*)[sv->_detailView viewWithTag:7790];
            if ([nm isKindOfClass:UILabel.class]) nm.text = v;
            UILabel *an = (UILabel*)[sv->_accountContainer viewWithTag:7782];
            if ([an isKindOfClass:UILabel.class]) an.text = v;
            [sv showPopup:@"PROFILE UPDATED"];
            // Save online so the dashboard shows the updated name for this key.
            ZENProfileSyncOnline(v, ZENProfileAvatarData(), nil);
        }
    }]];
    [self presentViewController:a animated:YES completion:nil];
}

-(void)changeAvatarTap {
    PHPickerConfiguration *cfg = [[PHPickerConfiguration alloc] init];
    cfg.filter = [PHPickerFilter imagesFilter];
    cfg.selectionLimit = 1;
    PHPickerViewController *pk = [[PHPickerViewController alloc] initWithConfiguration:cfg];
    pk.delegate = self;
    [self presentViewController:pk animated:YES completion:nil];
}

-(void)picker:(PHPickerViewController *)picker didFinishPicking:(NSArray<PHPickerResult *> *)results {
    [picker dismissViewControllerAnimated:YES completion:nil];
    PHPickerResult *r = results.firstObject;
    if (![r.itemProvider canLoadObjectOfClass:UIImage.class]) return;
    __weak ZENMainVC *ws = self;
    [r.itemProvider loadObjectOfClass:UIImage.class completionHandler:^(UIImage *img, NSError *err) {
        if (!img) return;
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong ZENMainVC *sv = ws; if (!sv) return;
            NSData *d = UIImageJPEGRepresentation(img, 0.85);
            if ([d writeToFile:[sv zenProfileAvatarPath] atomically:YES]) {
                UIImage *saved = [UIImage imageWithData:d];
                UIImageView *av = (UIImageView*)[sv->_detailView viewWithTag:7791];
                if ([av isKindOfClass:UIImageView.class]) av.image = saved;
                UIImageView *aav = (UIImageView*)[sv->_accountContainer viewWithTag:7781];
                if ([aav isKindOfClass:UIImageView.class]) aav.image = saved;
                [sv showPopup:@"AVATAR UPDATED"];
                // Save online so the dashboard shows the updated icon for this key.
                NSData *small = UIImageJPEGRepresentation(ZENResizedAvatar(img, 512), 0.82);
                if (small.length) ZENProfileSyncOnline([sv zenProfileName], small, nil);
            }
        });
    }];
}

-(UIView*)buildProfilePage {
    UIScrollView *sv = [UIScrollView new];
    sv.translatesAutoresizingMaskIntoConstraints = NO;
    sv.showsVerticalScrollIndicator = NO;
    UIView *c = [UIView new]; c.translatesAutoresizingMaskIntoConstraints = NO; [sv addSubview:c];

    UIImage *avImg = [self zenProfileAvatarImage] ?: ZENLogoImage();
    UIButton *avBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    avBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [avBtn addTarget:self action:@selector(changeAvatarTap) forControlEvents:UIControlEventTouchUpInside];
    [c addSubview:avBtn];

    UIImageView *av = [[UIImageView alloc] initWithImage:avImg];
    av.tag = 7791; av.translatesAutoresizingMaskIntoConstraints = NO;
    av.contentMode = UIViewContentModeScaleAspectFill;
    av.layer.cornerRadius = 46; av.layer.masksToBounds = YES;
    av.layer.borderWidth = 1.4; av.layer.borderColor = [ZENTheme hairlineStrong].CGColor;
    av.userInteractionEnabled = NO;
    [avBtn addSubview:av];

    UIImageView *cam = [UIImageView new]; cam.translatesAutoresizingMaskIntoConstraints = NO;
    cam.image = [UIImage systemImageNamed:@"camera.fill"]; cam.tintColor = [ZENTheme black05];
    cam.backgroundColor = [ZENTheme silver]; cam.contentMode = UIViewContentModeScaleAspectFit;
    cam.layer.cornerRadius = 13; cam.layer.borderWidth = 2; cam.layer.borderColor = [ZENTheme black05].CGColor;
    [avBtn addSubview:cam];

    UILabel *name = [UILabel new]; name.tag = 7790; name.translatesAutoresizingMaskIntoConstraints = NO;
    name.text = [self zenProfileName]; name.font = [UIFont systemFontOfSize:23 weight:UIFontWeightHeavy];
    name.textColor = [ZENTheme silverHi]; name.textAlignment = NSTextAlignmentCenter;
    [c addSubview:name];

    UIButton *editName = [UIButton buttonWithType:UIButtonTypeSystem];
    editName.translatesAutoresizingMaskIntoConstraints = NO;
    [editName setTitle:@"EDIT NAME" forState:0];
    [editName setTitleColor:[ZENTheme silver] forState:0];
    editName.titleLabel.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightBold];
    editName.backgroundColor = [ZENTheme glassFillHi]; editName.layer.cornerRadius = 12;
    editName.layer.borderWidth = 1; editName.layer.borderColor = [ZENTheme hairlineStrong].CGColor;
    editName.contentEdgeInsets = UIEdgeInsetsMake(7, 14, 7, 14);
    [editName addTarget:self action:@selector(editProfileName) forControlEvents:UIControlEventTouchUpInside];
    [c addSubview:editName];

    NSString *key = [[NSUserDefaults standardUserDefaults] stringForKey:kSavedKey] ?: @"—";
    NSString *premId = key.length > 12 ? [NSString stringWithFormat:@"%@…%@", [key substringToIndex:6], [key substringFromIndex:key.length-4]] : key;
    UIView *idCard = ZENGlassView(18); idCard.translatesAutoresizingMaskIntoConstraints = NO; idCard.backgroundColor = [ZENTheme black12];
    [c addSubview:idCard];
    UILabel *idCap = [UILabel new]; idCap.translatesAutoresizingMaskIntoConstraints = NO; idCap.text = @"PREMIUM ID";
    idCap.font = [UIFont monospacedSystemFontOfSize:9.5 weight:UIFontWeightBold]; idCap.textColor = [ZENTheme silverMute];
    [idCard addSubview:idCap];
    UILabel *idVal = [UILabel new]; idVal.translatesAutoresizingMaskIntoConstraints = NO; idVal.text = premId;
    idVal.font = [UIFont monospacedSystemFontOfSize:14 weight:UIFontWeightBold]; idVal.textColor = [ZENTheme silverHi];
    idVal.adjustsFontSizeToFitWidth = YES; idVal.minimumScaleFactor = 0.7;
    [idCard addSubview:idVal];
    UIButton *copyId = [UIButton buttonWithType:UIButtonTypeSystem]; copyId.translatesAutoresizingMaskIntoConstraints = NO;
    [copyId setImage:[UIImage systemImageNamed:@"doc.on.doc"] forState:0]; copyId.tintColor = [ZENTheme silverMute];
    [copyId addTarget:self action:@selector(copyLicenseKeyTap:) forControlEvents:UIControlEventTouchUpInside];
    [idCard addSubview:copyId];

    // Device status
    BOOL supported = NO; NSString *supSub = @"Device / OS not supported";
    if (FFWorseQuerySupported()) {
        BOOL ready = FFWorseQueryPrepare();
        supported = ready || FFWorseQueryHasSandboxAccess() || FFKernelExploitHasSandboxAccess();
        if (supported) supSub = @"Ready to use functions";
        else { NSString *r = FFWorseQueryFailureReason(); supSub = r.length ? r : FFWorseQueryStatusText(); }
    } else {
        NSOperatingSystemVersion ov = NSProcessInfo.processInfo.operatingSystemVersion;
        if (ov.majorVersion == 15 || (ov.majorVersion == 16 && (ov.minorVersion < 7 || (ov.minorVersion == 7 && ov.patchVersion <= 16)))) {
            supported = YES; supSub = @"Ready (blobswap / kexploit)";
        }
    }
    UIView *statusCard = ZENGlassView(18); statusCard.translatesAutoresizingMaskIntoConstraints = NO; statusCard.backgroundColor = [ZENTheme black12];
    [c addSubview:statusCard];
    UIView *srow = [self createAccountRowWithIcon:(supported ? @"checkmark.shield.fill" : @"exclamationmark.shield.fill")
                                            title:@"Device Status" subtitle:supSub
                                      rightBadge:(supported ? @"Ready" : @"Unsupported") isBadgeGreen:supported];
    [statusCard addSubview:srow];

    // Developer
    UIView *devCard = ZENGlassView(18); devCard.translatesAutoresizingMaskIntoConstraints = NO; devCard.backgroundColor = [ZENTheme black12];
    [c addSubview:devCard];
    UILabel *dCap = [UILabel new]; dCap.translatesAutoresizingMaskIntoConstraints = NO; dCap.text = @"DEVELOPER";
    dCap.font = [UIFont monospacedSystemFontOfSize:9.5 weight:UIFontWeightBold]; dCap.textColor = [ZENTheme silverMute];
    [devCard addSubview:dCap];
    UILabel *dName = [UILabel new]; dName.translatesAutoresizingMaskIntoConstraints = NO; dName.text = @"Shafay";
    dName.font = [UIFont systemFontOfSize:20 weight:UIFontWeightBlack]; dName.textColor = [ZENTheme silverHi];
    [devCard addSubview:dName];
    UILabel *dSub = [UILabel new]; dSub.translatesAutoresizingMaskIntoConstraints = NO;
    dSub.text = @"ZEN · Black / Silver Glass"; dSub.font = [ZENTheme captionFont]; dSub.textColor = [ZENTheme silverMute];
    [devCard addSubview:dSub];

    [NSLayoutConstraint activateConstraints:@[
        [c.topAnchor constraintEqualToAnchor:sv.topAnchor], [c.bottomAnchor constraintEqualToAnchor:sv.bottomAnchor],
        [c.leadingAnchor constraintEqualToAnchor:sv.leadingAnchor], [c.trailingAnchor constraintEqualToAnchor:sv.trailingAnchor],
        [c.widthAnchor constraintEqualToAnchor:sv.widthAnchor],

        [avBtn.topAnchor constraintEqualToAnchor:c.topAnchor constant:18],
        [avBtn.centerXAnchor constraintEqualToAnchor:c.centerXAnchor],
        [avBtn.widthAnchor constraintEqualToConstant:92], [avBtn.heightAnchor constraintEqualToConstant:92],
        [av.topAnchor constraintEqualToAnchor:avBtn.topAnchor], [av.leadingAnchor constraintEqualToAnchor:avBtn.leadingAnchor],
        [av.trailingAnchor constraintEqualToAnchor:avBtn.trailingAnchor], [av.bottomAnchor constraintEqualToAnchor:avBtn.bottomAnchor],
        [cam.trailingAnchor constraintEqualToAnchor:avBtn.trailingAnchor constant:2],
        [cam.bottomAnchor constraintEqualToAnchor:avBtn.bottomAnchor constant:2],
        [cam.widthAnchor constraintEqualToConstant:26], [cam.heightAnchor constraintEqualToConstant:26],

        [name.topAnchor constraintEqualToAnchor:avBtn.bottomAnchor constant:12],
        [name.centerXAnchor constraintEqualToAnchor:c.centerXAnchor],
        [name.leadingAnchor constraintGreaterThanOrEqualToAnchor:c.leadingAnchor constant:16],
        [name.trailingAnchor constraintLessThanOrEqualToAnchor:c.trailingAnchor constant:-16],
        [editName.topAnchor constraintEqualToAnchor:name.bottomAnchor constant:10],
        [editName.centerXAnchor constraintEqualToAnchor:c.centerXAnchor],

        [idCard.topAnchor constraintEqualToAnchor:editName.bottomAnchor constant:20],
        [idCard.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [idCard.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],
        [idCap.topAnchor constraintEqualToAnchor:idCard.topAnchor constant:14], [idCap.leadingAnchor constraintEqualToAnchor:idCard.leadingAnchor constant:16],
        [idVal.topAnchor constraintEqualToAnchor:idCap.bottomAnchor constant:5], [idVal.leadingAnchor constraintEqualToAnchor:idCap.leadingAnchor],
        [idVal.trailingAnchor constraintLessThanOrEqualToAnchor:copyId.leadingAnchor constant:-10],
        [copyId.trailingAnchor constraintEqualToAnchor:idCard.trailingAnchor constant:-16], [copyId.centerYAnchor constraintEqualToAnchor:idCard.centerYAnchor],
        [copyId.widthAnchor constraintEqualToConstant:22], [copyId.heightAnchor constraintEqualToConstant:22],
        [idVal.bottomAnchor constraintEqualToAnchor:idCard.bottomAnchor constant:-14],

        [statusCard.topAnchor constraintEqualToAnchor:idCard.bottomAnchor constant:14],
        [statusCard.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [statusCard.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],
        [srow.topAnchor constraintEqualToAnchor:statusCard.topAnchor constant:4], [srow.leadingAnchor constraintEqualToAnchor:statusCard.leadingAnchor],
        [srow.trailingAnchor constraintEqualToAnchor:statusCard.trailingAnchor], [srow.heightAnchor constraintEqualToConstant:52],
        [srow.bottomAnchor constraintEqualToAnchor:statusCard.bottomAnchor constant:-6],

        [devCard.topAnchor constraintEqualToAnchor:statusCard.bottomAnchor constant:14],
        [devCard.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [devCard.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],
        [dCap.topAnchor constraintEqualToAnchor:devCard.topAnchor constant:14], [dCap.leadingAnchor constraintEqualToAnchor:devCard.leadingAnchor constant:16],
        [dName.topAnchor constraintEqualToAnchor:dCap.bottomAnchor constant:4], [dName.leadingAnchor constraintEqualToAnchor:dCap.leadingAnchor],
        [dSub.topAnchor constraintEqualToAnchor:dName.bottomAnchor constant:2], [dSub.leadingAnchor constraintEqualToAnchor:dName.leadingAnchor],
        [dSub.bottomAnchor constraintEqualToAnchor:devCard.bottomAnchor constant:-14],

        [devCard.bottomAnchor constraintEqualToAnchor:c.bottomAnchor constant:-20],
    ]];
    return sv;
}

#pragma mark - License page

-(UIView*)buildLicensePage {
    UIScrollView *sv = [UIScrollView new];
    sv.translatesAutoresizingMaskIntoConstraints = NO;
    sv.showsVerticalScrollIndicator = NO;
    UIView *c = [UIView new]; c.translatesAutoresizingMaskIntoConstraints = NO; [sv addSubview:c];

    NSString *key = [[NSUserDefaults standardUserDefaults] stringForKey:kSavedKey] ?: @"—";
    NSString *exp = [[NSUserDefaults standardUserDefaults] stringForKey:kKeyExpiresAt] ?: @"PERMANENT";
    NSString *created = [[NSUserDefaults standardUserDefaults] stringForKey:kKeyCreatedAt] ?: @"—";
    NSString *tierRawLic = [[NSUserDefaults standardUserDefaults] stringForKey:kKeyTier] ?: @"premium";
    NSString *tier = tierRawLic.uppercaseString;
    NSString *hwid = ZENGetHWID();
    NSString *hwShort = [NSString stringWithFormat:@"%@…", [[hwid substringToIndex:MIN(12,hwid.length)] uppercaseString]];
    NSString *dev = [NSString stringWithFormat:@"%@ · iOS %@", [UIDevice currentDevice].model, [UIDevice currentDevice].systemVersion];

    // Key hero
    UIView *keyCard = ZENGlassView(20); keyCard.translatesAutoresizingMaskIntoConstraints = NO; keyCard.backgroundColor = [ZENTheme black12];
    [c addSubview:keyCard];
    UILabel *kCap = [UILabel new]; kCap.translatesAutoresizingMaskIntoConstraints = NO; kCap.text = @"LICENSE KEY";
    kCap.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightBold]; kCap.textColor = [ZENTheme silverMute];
    [keyCard addSubview:kCap];
    UILabel *kVal = [UILabel new]; kVal.translatesAutoresizingMaskIntoConstraints = NO; kVal.text = key;
    kVal.font = [UIFont monospacedSystemFontOfSize:14 weight:UIFontWeightBold]; kVal.textColor = [ZENTheme silverHi];
    kVal.numberOfLines = 2; kVal.adjustsFontSizeToFitWidth = YES; kVal.minimumScaleFactor = 0.6;
    [keyCard addSubview:kVal];
    UIButton *kCopy = [UIButton buttonWithType:UIButtonTypeSystem]; kCopy.translatesAutoresizingMaskIntoConstraints = NO;
    [kCopy setImage:[UIImage systemImageNamed:@"doc.on.doc.fill"] forState:0]; kCopy.tintColor = [ZENTheme silver];
    [kCopy addTarget:self action:@selector(copyLicenseKeyTap:) forControlEvents:UIControlEventTouchUpInside];
    [keyCard addSubview:kCopy];

    // Live timer
    UIView *timerCard = ZENGlassView(20); timerCard.translatesAutoresizingMaskIntoConstraints = NO; timerCard.backgroundColor = [ZENTheme black12];
    [c addSubview:timerCard];
    UILabel *tHead = [UILabel new]; tHead.translatesAutoresizingMaskIntoConstraints = NO; tHead.text = @"LIVE LICENSE TIMER";
    tHead.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightBold]; tHead.textColor = [ZENTheme silver];
    [timerCard addSubview:tHead];
    _timerLbl = [UILabel new]; _timerLbl.translatesAutoresizingMaskIntoConstraints = NO; _timerLbl.text = @"--:--:--";
    _timerLbl.font = [UIFont monospacedSystemFontOfSize:24 weight:UIFontWeightBlack]; _timerLbl.textColor = [ZENTheme silverHi];
    [timerCard addSubview:_timerLbl];
    _timerStatusLbl = [UILabel new]; _timerStatusLbl.translatesAutoresizingMaskIntoConstraints = NO; _timerStatusLbl.text = @"● ACTIVE";
    _timerStatusLbl.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightBold]; _timerStatusLbl.textColor = ZENGreen;
    [timerCard addSubview:_timerStatusLbl];

    // Info rows
    UIView *info = ZENGlassView(18); info.translatesAutoresizingMaskIntoConstraints = NO; info.backgroundColor = [ZENTheme black12];
    [c addSubview:info];
    NSArray *rows = @[
        [self createAccountRowWithIcon:@"crown.fill" title:@"Plan" rightValue:tier],
        [self createAccountRowWithIcon:@"calendar" title:@"Valid Until" rightValue:exp],
        [self createAccountRowWithIcon:@"clock.arrow.circlepath" title:@"Activated" rightValue:created],
        [self createAccountRowWithIcon:@"iphone" title:@"Device" rightValue:dev],
        [self createAccountRowWithIcon:@"cpu" title:@"HWID" rightValue:hwShort],
    ];
    UIView *prev = nil;
    for (UIView *r in rows) {
        r.translatesAutoresizingMaskIntoConstraints = NO;
        [info addSubview:r];
        [r.leadingAnchor constraintEqualToAnchor:info.leadingAnchor].active = YES;
        [r.trailingAnchor constraintEqualToAnchor:info.trailingAnchor].active = YES;
        [r.heightAnchor constraintEqualToConstant:46].active = YES;
        if (!prev) [r.topAnchor constraintEqualToAnchor:info.topAnchor constant:4].active = YES;
        else [r.topAnchor constraintEqualToAnchor:prev.bottomAnchor].active = YES;
        prev = r;
    }
    [prev.bottomAnchor constraintEqualToAnchor:info.bottomAnchor constant:-6].active = YES;

    UIButton *reset = [self zenActionButton:@"RESET MY KEY" icon:@"arrow.counterclockwise" style:1];
    [reset addTarget:self action:@selector(zenResetKeyConfirm) forControlEvents:UIControlEventTouchUpInside];
    [c addSubview:reset];
    UIButton *change = [self zenActionButton:@"CHANGE LICENSE KEY" icon:@"key.icloud.fill" style:0];
    [change addTarget:self action:@selector(changeKeyTap) forControlEvents:UIControlEventTouchUpInside];
    [c addSubview:change];

    [NSLayoutConstraint activateConstraints:@[
        [c.topAnchor constraintEqualToAnchor:sv.topAnchor], [c.bottomAnchor constraintEqualToAnchor:sv.bottomAnchor],
        [c.leadingAnchor constraintEqualToAnchor:sv.leadingAnchor], [c.trailingAnchor constraintEqualToAnchor:sv.trailingAnchor],
        [c.widthAnchor constraintEqualToAnchor:sv.widthAnchor],

        [keyCard.topAnchor constraintEqualToAnchor:c.topAnchor constant:14],
        [keyCard.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [keyCard.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],
        [kCap.topAnchor constraintEqualToAnchor:keyCard.topAnchor constant:16], [kCap.leadingAnchor constraintEqualToAnchor:keyCard.leadingAnchor constant:16],
        [kVal.topAnchor constraintEqualToAnchor:kCap.bottomAnchor constant:6], [kVal.leadingAnchor constraintEqualToAnchor:kCap.leadingAnchor],
        [kVal.trailingAnchor constraintLessThanOrEqualToAnchor:kCopy.leadingAnchor constant:-10],
        [kCopy.trailingAnchor constraintEqualToAnchor:keyCard.trailingAnchor constant:-16], [kCopy.centerYAnchor constraintEqualToAnchor:keyCard.centerYAnchor],
        [kCopy.widthAnchor constraintEqualToConstant:24], [kCopy.heightAnchor constraintEqualToConstant:24],
        [kVal.bottomAnchor constraintEqualToAnchor:keyCard.bottomAnchor constant:-16],

        [timerCard.topAnchor constraintEqualToAnchor:keyCard.bottomAnchor constant:14],
        [timerCard.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [timerCard.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],
        [tHead.topAnchor constraintEqualToAnchor:timerCard.topAnchor constant:16], [tHead.leadingAnchor constraintEqualToAnchor:timerCard.leadingAnchor constant:16],
        [_timerLbl.topAnchor constraintEqualToAnchor:tHead.bottomAnchor constant:8], [_timerLbl.leadingAnchor constraintEqualToAnchor:tHead.leadingAnchor],
        [_timerStatusLbl.topAnchor constraintEqualToAnchor:_timerLbl.bottomAnchor constant:6], [_timerStatusLbl.leadingAnchor constraintEqualToAnchor:tHead.leadingAnchor],
        [_timerStatusLbl.bottomAnchor constraintEqualToAnchor:timerCard.bottomAnchor constant:-16],

        [info.topAnchor constraintEqualToAnchor:timerCard.bottomAnchor constant:14],
        [info.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [info.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],

        [reset.topAnchor constraintEqualToAnchor:info.bottomAnchor constant:20],
        [reset.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [reset.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],
        [reset.heightAnchor constraintEqualToConstant:52],
        [change.topAnchor constraintEqualToAnchor:reset.bottomAnchor constant:12],
        [change.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [change.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],
        [change.heightAnchor constraintEqualToConstant:52],
        [change.bottomAnchor constraintEqualToAnchor:c.bottomAnchor constant:-20],
    ]];

    if (_clockTimer) { [_clockTimer invalidate]; _clockTimer = nil; }
    [self updateLiveClock];
    _clockTimer = [NSTimer scheduledTimerWithTimeInterval:1.0 target:self selector:@selector(updateLiveClock) userInfo:nil repeats:YES];
    return sv;
}

#pragma mark - Device page

-(UIView*)buildDevicePage {
    UIScrollView *sv = [UIScrollView new];
    sv.translatesAutoresizingMaskIntoConstraints = NO;
    sv.showsVerticalScrollIndicator = NO;
    UIView *c = [UIView new]; c.translatesAutoresizingMaskIntoConstraints = NO; [sv addSubview:c];

    BOOL supported = NO; NSString *supSub = @"Device / OS not supported";
    if (FFWorseQuerySupported()) {
        BOOL ready = FFWorseQueryPrepare();
        supported = ready || FFWorseQueryHasSandboxAccess() || FFKernelExploitHasSandboxAccess();
        if (supported) supSub = @"Ready to use functions";
        else { NSString *r = FFWorseQueryFailureReason(); supSub = r.length ? r : FFWorseQueryStatusText(); }
    } else {
        NSOperatingSystemVersion ov = NSProcessInfo.processInfo.operatingSystemVersion;
        if (ov.majorVersion == 15 || (ov.majorVersion == 16 && (ov.minorVersion < 7 || (ov.minorVersion == 7 && ov.patchVersion <= 16)))) {
            supported = YES; supSub = @"Ready (blobswap / kexploit)";
        }
    }

    UIView *statusCard = ZENGlassView(20); statusCard.translatesAutoresizingMaskIntoConstraints = NO; statusCard.backgroundColor = [ZENTheme black12];
    [c addSubview:statusCard];
    UIView *srow = [self createAccountRowWithIcon:(supported ? @"checkmark.shield.fill" : @"exclamationmark.shield.fill")
                                            title:@"Device Status" subtitle:supSub
                                      rightBadge:(supported ? @"Supported" : @"Unsupported") isBadgeGreen:supported];
    [statusCard addSubview:srow];

    NSString *hwid = ZENGetHWID();
    UIView *info = ZENGlassView(18); info.translatesAutoresizingMaskIntoConstraints = NO; info.backgroundColor = [ZENTheme black12];
    [c addSubview:info];
    NSArray *rows = @[
        [self createAccountRowWithIcon:@"iphone" title:@"Model" rightValue:[UIDevice currentDevice].model],
        [self createAccountRowWithIcon:@"gearshape" title:@"iOS Version" rightValue:[UIDevice currentDevice].systemVersion],
        [self createAccountRowWithIcon:@"cpu" title:@"HWID" rightValue:[NSString stringWithFormat:@"%@…", [[hwid substringToIndex:MIN(12,hwid.length)] uppercaseString]]],
        [self createAccountRowWithIcon:@"number" title:@"Device ID" rightValue:hwid],
    ];
    UIView *prev = nil;
    for (UIView *r in rows) {
        r.translatesAutoresizingMaskIntoConstraints = NO;
        [info addSubview:r];
        [r.leadingAnchor constraintEqualToAnchor:info.leadingAnchor].active = YES;
        [r.trailingAnchor constraintEqualToAnchor:info.trailingAnchor].active = YES;
        [r.heightAnchor constraintEqualToConstant:48].active = YES;
        if (!prev) [r.topAnchor constraintEqualToAnchor:info.topAnchor constant:4].active = YES;
        else [r.topAnchor constraintEqualToAnchor:prev.bottomAnchor].active = YES;
        prev = r;
    }
    [prev.bottomAnchor constraintEqualToAnchor:info.bottomAnchor constant:-6].active = YES;

    UIButton *copy = [self zenActionButton:@"COPY DEVICE ID" icon:@"doc.on.doc" style:1];
    [copy addTarget:self action:@selector(copyDeviceIDTap) forControlEvents:UIControlEventTouchUpInside];
    [c addSubview:copy];

    [NSLayoutConstraint activateConstraints:@[
        [c.topAnchor constraintEqualToAnchor:sv.topAnchor], [c.bottomAnchor constraintEqualToAnchor:sv.bottomAnchor],
        [c.leadingAnchor constraintEqualToAnchor:sv.leadingAnchor], [c.trailingAnchor constraintEqualToAnchor:sv.trailingAnchor],
        [c.widthAnchor constraintEqualToAnchor:sv.widthAnchor],

        [statusCard.topAnchor constraintEqualToAnchor:c.topAnchor constant:14],
        [statusCard.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [statusCard.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],
        [srow.topAnchor constraintEqualToAnchor:statusCard.topAnchor constant:4], [srow.leadingAnchor constraintEqualToAnchor:statusCard.leadingAnchor],
        [srow.trailingAnchor constraintEqualToAnchor:statusCard.trailingAnchor], [srow.heightAnchor constraintEqualToConstant:54],
        [srow.bottomAnchor constraintEqualToAnchor:statusCard.bottomAnchor constant:-6],

        [info.topAnchor constraintEqualToAnchor:statusCard.bottomAnchor constant:14],
        [info.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [info.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],

        [copy.topAnchor constraintEqualToAnchor:info.bottomAnchor constant:20],
        [copy.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [copy.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],
        [copy.heightAnchor constraintEqualToConstant:52],
        [copy.bottomAnchor constraintEqualToAnchor:c.bottomAnchor constant:-20],
    ]];
    return sv;
}

-(UIView*)createAccountRowWithIcon:(NSString*)iconName title:(NSString*)title rightValue:(NSString*)rightValue {
    UIView *row = [UIView new];
    row.translatesAutoresizingMaskIntoConstraints = NO;
    
    UIImageView *iconView = [UIImageView new];
    iconView.translatesAutoresizingMaskIntoConstraints = NO;
    iconView.image = [UIImage systemImageNamed:iconName];
    iconView.tintColor = ZENRed;
    iconView.contentMode = UIViewContentModeScaleAspectFit;
    [row addSubview:iconView];
    
    UILabel *titleLbl = [UILabel new];
    titleLbl.translatesAutoresizingMaskIntoConstraints = NO;
    titleLbl.text = title;
    titleLbl.font = [UIFont systemFontOfSize:14 weight:UIFontWeightBold];
    titleLbl.textColor = [ZENTheme silverHi];
    [row addSubview:titleLbl];
    
    UILabel *valLbl = [UILabel new];
    valLbl.translatesAutoresizingMaskIntoConstraints = NO;
    valLbl.text = rightValue;
    valLbl.font = [UIFont systemFontOfSize:13 weight:UIFontWeightMedium];
    valLbl.textColor = [ZENTheme silverHi];
    valLbl.textAlignment = NSTextAlignmentRight;
    [row addSubview:valLbl];
    
    [NSLayoutConstraint activateConstraints:@[
        [iconView.leadingAnchor constraintEqualToAnchor:row.leadingAnchor constant:14],
        [iconView.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        [iconView.widthAnchor constraintEqualToConstant:20],
        [iconView.heightAnchor constraintEqualToConstant:20],
        
        [titleLbl.leadingAnchor constraintEqualToAnchor:iconView.trailingAnchor constant:12],
        [titleLbl.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        
        [valLbl.trailingAnchor constraintEqualToAnchor:row.trailingAnchor constant:-14],
        [valLbl.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        [valLbl.leadingAnchor constraintGreaterThanOrEqualToAnchor:titleLbl.trailingAnchor constant:10],
    ]];
    
    return row;
}

-(UIView*)createAccountRowWithIcon:(NSString*)iconName title:(NSString*)title subtitle:(NSString*)subtitle rightBadge:(NSString*)badgeText isBadgeGreen:(BOOL)isGreen {
    UIView *row = [UIView new];
    row.translatesAutoresizingMaskIntoConstraints = NO;
    
    UIImageView *iconView = [UIImageView new];
    iconView.translatesAutoresizingMaskIntoConstraints = NO;
    iconView.image = [UIImage systemImageNamed:iconName];
    iconView.tintColor = ZENRed;
    iconView.contentMode = UIViewContentModeScaleAspectFit;
    [row addSubview:iconView];
    
    UILabel *titleLbl = [UILabel new];
    titleLbl.translatesAutoresizingMaskIntoConstraints = NO;
    titleLbl.text = title;
    titleLbl.font = [UIFont systemFontOfSize:14 weight:UIFontWeightBold];
    titleLbl.textColor = [ZENTheme silverHi];
    [row addSubview:titleLbl];
    
    UILabel *subLbl = [UILabel new];
    subLbl.translatesAutoresizingMaskIntoConstraints = NO;
    subLbl.text = subtitle;
    subLbl.font = [UIFont systemFontOfSize:10.5 weight:UIFontWeightMedium];
    subLbl.textColor = [ZENTheme silverMid];
    [row addSubview:subLbl];
    
    UIView *badge = [UIView new];
    badge.translatesAutoresizingMaskIntoConstraints = NO;
    badge.backgroundColor = [ZENTheme glassFillHi];
    badge.layer.cornerRadius = 10;
    badge.layer.borderWidth = 0.8;
    badge.layer.borderColor = isGreen ? [[ZENTheme success] colorWithAlphaComponent:0.6].CGColor : [ZENTheme danger].CGColor;
    [row addSubview:badge];
    
    UILabel *badgeLbl = [UILabel new];
    badgeLbl.translatesAutoresizingMaskIntoConstraints = NO;
    badgeLbl.text = badgeText;
    badgeLbl.font = [UIFont systemFontOfSize:10 weight:UIFontWeightBold];
    badgeLbl.textColor = isGreen ? [ZENTheme success] : [ZENTheme danger];
    [badge addSubview:badgeLbl];
    
    [NSLayoutConstraint activateConstraints:@[
        [iconView.leadingAnchor constraintEqualToAnchor:row.leadingAnchor constant:14],
        [iconView.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        [iconView.widthAnchor constraintEqualToConstant:22],
        [iconView.heightAnchor constraintEqualToConstant:22],
        
        [titleLbl.leadingAnchor constraintEqualToAnchor:iconView.trailingAnchor constant:12],
        [titleLbl.topAnchor constraintEqualToAnchor:row.topAnchor constant:8],
        
        [subLbl.leadingAnchor constraintEqualToAnchor:titleLbl.leadingAnchor],
        [subLbl.topAnchor constraintEqualToAnchor:titleLbl.bottomAnchor constant:2],
        
        [badge.trailingAnchor constraintEqualToAnchor:row.trailingAnchor constant:-14],
        [badge.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        
        [badgeLbl.topAnchor constraintEqualToAnchor:badge.topAnchor constant:3],
        [badgeLbl.bottomAnchor constraintEqualToAnchor:badge.bottomAnchor constant:-3],
        [badgeLbl.leadingAnchor constraintEqualToAnchor:badge.leadingAnchor constant:10],
        [badgeLbl.trailingAnchor constraintEqualToAnchor:badge.trailingAnchor constant:-10],
    ]];
    
    return row;
}

-(void)copyLicenseKeyTap:(UITapGestureRecognizer*)gesture {
    NSString *key = [[NSUserDefaults standardUserDefaults] stringForKey:kSavedKey] ?: @"";
    if (!key.length) return;
    [UIPasteboard generalPasteboard].string = key;
    UIImpactFeedbackGenerator *impact = [[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleLight];
    [impact impactOccurred];
    [self showZenHUD:@"License Key Copied"];
}
-(void)signOutTap {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"SIGN OUT?"
                                                                   message:@"This will sign out and remove the saved key from this device."
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"CANCEL" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"SIGN OUT" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *action) {
        [self logoutTap];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

-(void)changeKeyTap {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"CHANGE KEY?"
                                                                   message:@"This will remove the currently saved key. You will need to enter another key to continue."
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"CANCEL" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"CHANGE KEY" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *action) {
        [self logoutTap];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

-(void)resetKeyTap {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"RESET MY KEY?"
        message:@"This clears the device / HWID binding for your license so it can be activated on this device again. Your key stays valid. Continue?"
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"CANCEL" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"RESET KEY" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *action) {
        [self performResetKey];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

-(void)performResetKey {
    NSString *urlStr = [NSString stringWithFormat:@"%@/api/v2/keys/reset", kServerBase];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]];
    req.HTTPMethod = @"POST";
    [req setCachePolicy:NSURLRequestReloadIgnoringLocalCacheData];
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    req.HTTPBody = [@"{}" dataUsingEncoding:NSUTF8StringEncoding];
    req.timeoutInterval = 20.0;
    ZENSignRequest(req, ZENGetHWID());

    __weak ZENMainVC *ws = self;
    [[ZENSecureSession() dataTaskWithRequest:req completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
        NSInteger code = [r isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)r).statusCode : 0;
        NSString *msg = nil;
        if (d) {
            NSDictionary *j = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
            if ([j isKindOfClass:NSDictionary.class]) {
                if ([j[@"message"] isKindOfClass:NSString.class]) msg = j[@"message"];
                else if ([j[@"error"] isKindOfClass:NSString.class]) msg = j[@"error"];
            }
        }
        BOOL ok = (code >= 200 && code < 300);
        if (!msg.length) {
            if (ok) msg = @"Device binding reset. Please sign in again.";
            else if (e) msg = @"Network error. Please try again.";
            else msg = [NSString stringWithFormat:@"Reset failed (server %ld).", (long)code];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong ZENMainVC *sv = ws; if (!sv) return;
            UIAlertController *done = [UIAlertController alertControllerWithTitle:(ok ? @"KEY RESET" : @"RESET FAILED")
                                                                          message:msg
                                                                   preferredStyle:UIAlertControllerStyleAlert];
            [done addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
                if (ok) [sv logoutTap];
            }]];
            [sv presentViewController:done animated:YES completion:nil];
        });
    }] resume];
}

-(void)logoutTap {
    [[NSUserDefaults standardUserDefaults] removeObjectForKey:kSavedKey];
    [[NSUserDefaults standardUserDefaults] removeObjectForKey:kKeyCreatedAt];
    [[NSUserDefaults standardUserDefaults] removeObjectForKey:kKeyExpiresAt];
    [[NSUserDefaults standardUserDefaults] synchronize];
    ZENInjectorVC *rootVC = (ZENInjectorVC *)[UIApplication sharedApplication].windows.firstObject.rootViewController;
    if(![rootVC isKindOfClass:[ZENInjectorVC class]]) {
        rootVC = (ZENInjectorVC *)[UIApplication sharedApplication].keyWindow.rootViewController;
    }
    if([rootVC isKindOfClass:[ZENInjectorVC class]]) {
        [rootVC showAuth];
    }
}

-(void)selectGameModeTap:(UIButton*)btn{
    if (btn.tag == 100) {
        self.selectedGameMode = @"FFTH";
    } else {
        self.selectedGameMode = @"FFMAX";
    }
    [self refreshModeLabels];
    [_tv reloadData];
    
    if (_modeOverlay) {
        [UIView animateWithDuration:0.25 animations:^{
            self->_modeOverlay.alpha = 0;
        } completion:^(BOOL finished) {
            [self->_modeOverlay removeFromSuperview];
            self->_modeOverlay = nil;
        }];
    }
}
-(void)buildBackground{
    ZENAnimatedBackgroundView *bg=[[ZENAnimatedBackgroundView alloc] initWithFrame:self.view.bounds];
    bg.autoresizingMask=UIViewAutoresizingFlexibleWidth|UIViewAutoresizingFlexibleHeight;
    bg.logoY=0.5;
    bg.repeats=YES;
    bg.tag = 7710;
    BOOL fxOn = YES;
    if ([[NSUserDefaults standardUserDefaults] objectForKey:@"zen_bg_effects"]) {
        fxOn = [[NSUserDefaults standardUserDefaults] boolForKey:@"zen_bg_effects"];
    }
    bg.alpha = fxOn ? 1.0 : 0.0;
    [self.view insertSubview:bg atIndex:0];
}
-(void)loadConfig{
    _connLbl.text=@"Connecting...";_connLbl.textColor=ZENGray;
    // Manual / foreground refresh: drop cached remote icons so changed dashboard
    // artwork is re-fetched instead of served from the in-memory image cache.
    [ZENIconCache() removeAllObjects];
    [ZENConfig fetch:^(ZENConfig*c,NSError*e){
        if(!c){
            self->_connLbl.text=@"Offline";self->_connLbl.textColor=UIColor.systemRedColor;
            [self refreshAllOnlineContent];
            return;
        }
        self->_cfg=c;
        self->_connLbl.text=@"Connected";self->_connLbl.textColor=ZENGreen;
        [self applyOptionLocks];
        ZENSyncRemoteMedia(c);
        [self refreshAimNote];
        [self processNotificationsAndNotice:c];
        [self->_tv reloadData];
        [self refreshAllOnlineContent];
    }];
}
// ── Injection ─────────────────────────────────────────────────────
// ── Phase 4: live online functions (v2 category functions) ─────────
-(NSString*)zenSlotDownloadURL:(ZENSlot*)slot opt:(NSInteger)opt {
    if (slot.v2Id.length) {
        return [NSString stringWithFormat:@"%@/api/v2/functions/%@/file", kServerBase, slot.v2Id];
    }
    return [NSString stringWithFormat:@"%@/slot-file/%ld/%ld", kServerBase, (long)opt, (long)slot.slotId];
}

-(NSInteger)zenStableId:(NSString*)s {
    unsigned long h = 5381;
    const char *p = s.UTF8String ?: "";
    for (NSUInteger i = 0; p[i]; i++) h = ((h << 5) + h) + (unsigned char)p[i];
    return (NSInteger)(h & 0x7fffffffUL);
}

-(ZENSlot*)zenSlotFromV2Function:(NSDictionary*)f categoryPath:(NSString*)catPath {
    ZENSlot *s = [ZENSlot new];
    NSString *fid = [f[@"id"] isKindOfClass:NSString.class] ? f[@"id"] : @"";
    s.v2Id = fid;
    s.slotId = [self zenStableId:fid];
    s.name = [f[@"name"] isKindOfClass:NSString.class] ? f[@"name"] : @"Function";
    NSString *d = [f[@"description"] isKindOfClass:NSString.class] ? f[@"description"] : nil;
    if (!d.length && [f[@"applyNote"] isKindOfClass:NSString.class]) d = f[@"applyNote"];
    s.desc = d ?: @"";
    s.locked = [f[@"locked"] boolValue];
    s.tier = @"user";
    // Dashboard-managed function icon (data URL or remote URL), refreshed with every fetch.
    s.imageUrl = [f[@"icon"] isKindOfClass:NSString.class] ? (NSString *)f[@"icon"] : @"";
    NSDictionary *file = [f[@"file"] isKindOfClass:NSDictionary.class] ? f[@"file"] : nil;
    NSString *fn = file[@"name"];
    if (![fn isKindOfClass:NSString.class] || !fn.length)
        fn = [f[@"fileName"] isKindOfClass:NSString.class] ? f[@"fileName"] : @"file";
    s.fileName = fn;
    NSString *urlPath = file[@"url"];
    if ([urlPath isKindOfClass:NSString.class] && urlPath.length) {
        s.fileUrl = [urlPath hasPrefix:@"http"] ? urlPath : [kServerBase stringByAppendingString:urlPath];
    }
    NSString *tp = [f[@"targetPath"] isKindOfClass:NSString.class] ? f[@"targetPath"] : @"";
    if (!tp.length) tp = catPath ?: @"";
    if (tp.length) {
        // The category belongs to the selected game, so its path already carries
        // the correct bundle id. Populate the active mode's path field.
        if ([self.selectedGameMode isEqualToString:@"FFMAX"]) { s.ffmaxPath = tp; s.subPath = tp; }
        else { s.ffthPath = tp; s.subPath = tp; }
    }
    return s;
}

-(void)updateFunctionsStatus {
    if (!_functionsStatusLbl) return;
    if (_screen != ZENScreenFunctions) { _functionsStatusLbl.hidden = YES; return; }
    if ([self currentSlots].count > 0) { _functionsStatusLbl.hidden = YES; return; }
    _functionsStatusLbl.hidden = NO;
    if (_functionsLoading) _functionsStatusLbl.text = @"Loading online functions...";
    else if (_functionsError.length) _functionsStatusLbl.text = _functionsError;
    else if (_usingV2Functions) _functionsStatusLbl.text = @"No online functions in this category yet.";
    else _functionsStatusLbl.text = @"No functions available for this game.";
}

-(void)refreshAllOnlineContent {
    [self loadGames];
    if (_currentGameSlug.length) [self loadCategoriesForGame:_currentGameSlug silent:YES];
    if (_screen == ZENScreenFunctions && _selectedCategory) [self fetchFunctionsForCategory:_selectedCategory silent:YES];
}

-(void)reconcileActiveSlotWithSlots:(NSArray<ZENSlot*>*)slots opt:(NSInteger)opt mode:(NSString*)mode {
    NSString *ak = [self activeSlotKey];
    if (!ak.length || _toggleBusy) return;
    NSArray<NSString*> *pp = [ak componentsSeparatedByString:@":"];
    if (pp.count != 3) return;
    NSString *aMode = pp[0];
    NSInteger aOpt = pp[1].integerValue;
    NSInteger aSlot = pp[2].integerValue;
    NSString *modeC = mode.length ? mode : @"FFTH";
    if (![aMode isEqualToString:modeC] || aOpt != opt || aSlot <= 0) return;
    BOOL found = NO;
    for (ZENSlot *s in slots) {
        if (s.slotId == aSlot) { found = YES; break; }
    }
    if (found) return;
    // The active function disappeared from the dashboard: restore its original file
    // instead of leaving an orphaned patch behind.
    __weak ZENMainVC *ws = self;
    dispatch_async(ZENFileOpQueue(), ^{
        ZENRestoreResult res = ZENRestoreOriginalFilesForSlot(modeC, aOpt, aSlot, NULL);
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong ZENMainVC *sv = ws; if (!sv) return;
            if (res != ZENRestoreResultFailed) {
                [[sv activeSlotKeys] removeAllObjects];
                [sv reloadFunctionRows];
                ZENPlay(@"remove");
                [sv showZenHUD:@"REMOVED FUNCTION RESTORED"];
            }
        });
    });
}

-(void)fetchFunctionsForCategory:(NSDictionary*)cat silent:(BOOL)silent {
    NSString *cid = [cat[@"id"] isKindOfClass:NSString.class] ? cat[@"id"] : @"";
    if (!cid.length) { [self fallbackToLegacyFunctions]; return; }
    _selectedCategory = cat;
    if (!silent) {
        _functionsLoading = YES;
        _functionsError = nil;
        _usingV2Functions = YES;
        NSArray *prefetched = _prefetchedFunctions[cid];
        if (prefetched.count) {
            NSMutableArray<ZENSlot*> *m = [NSMutableArray arrayWithCapacity:prefetched.count];
            NSString *catPath = [cat[@"path"] isKindOfClass:NSString.class] ? cat[@"path"] : @"";
            for (id f in prefetched) if ([f isKindOfClass:NSDictionary.class]) [m addObject:[self zenSlotFromV2Function:f categoryPath:catPath]];
            _v2Slots = m;
        } else {
            _v2Slots = @[];
        }
        [_tv reloadData];
        [self updateFunctionsStatus];
    }
    NSString *enc = [cid stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLPathAllowedCharacterSet]] ?: cid;
    NSString *urlStr = [NSString stringWithFormat:@"%@/api/v2/categories/%@/functions", kServerBase, enc];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]];
    [req setCachePolicy:NSURLRequestReloadIgnoringLocalAndRemoteCacheData];
    [req setValue:@"no-cache, no-store, must-revalidate" forHTTPHeaderField:@"Cache-Control"];
    req.timeoutInterval = 20.0;
    ZENSignRequest(req, ZENGetHWID());
    __weak ZENMainVC *ws = self;
    [[ZENSecureSession() dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        NSHTTPURLResponse *hr = [resp isKindOfClass:NSHTTPURLResponse.class] ? (NSHTTPURLResponse*)resp : nil;
        NSArray *funcs = nil;
        if (data && !err && (!hr || (hr.statusCode >= 200 && hr.statusCode < 300))) {
            id j = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            if ([j isKindOfClass:NSDictionary.class] && [j[@"functions"] isKindOfClass:NSArray.class]) funcs = j[@"functions"];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong ZENMainVC *sv = ws; if (!sv) return;
            NSString *curId = [sv->_selectedCategory[@"id"] isKindOfClass:NSString.class] ? sv->_selectedCategory[@"id"] : @"";
            if (![curId isEqualToString:cid]) return; // stale category response
            sv->_functionsLoading = NO;
            if (funcs) {
                sv->_functionsError = nil;
                NSString *catPath = [cat[@"path"] isKindOfClass:NSString.class] ? cat[@"path"] : @"";
                NSMutableArray<ZENSlot*> *m = [NSMutableArray arrayWithCapacity:funcs.count];
                for (id f in funcs)
                    if ([f isKindOfClass:NSDictionary.class]) [m addObject:[sv zenSlotFromV2Function:f categoryPath:catPath]];
                sv->_v2Slots = m;
                sv->_usingV2Functions = YES;
                [sv reconcileActiveSlotWithSlots:m opt:[sv optForCurrentTab] mode:(sv.selectedGameMode ?: @"FFTH")];
                [sv->_tv reloadData];
                [sv updateFunctionsStatus];
            } else if (sv->_usingV2Functions && (silent || sv->_v2Slots.count > 0 || sv->_screen == ZENScreenFunctions)) {
                // Transient failure while refreshing: keep the current list instead of
                // wiping it. If the list is still empty show a retry hint.
                if (sv->_v2Slots.count == 0) {
                    sv->_functionsError = @"Could not load functions. Pull to refresh.";
                    [sv->_tv reloadData];
                    [sv updateFunctionsStatus];
                }
            } else {
                [sv fallbackToLegacyFunctions];
            }
        });
    }] resume];
}

-(void)fallbackToLegacyFunctions {
    _functionsLoading = NO;
    _functionsError = nil;
    _usingV2Functions = NO;
    _v2Slots = nil;
    [_tv reloadData];
    [self updateFunctionsStatus];
}

-(void)refreshCurrentFunctionsSilently {
    if (_screen != ZENScreenFunctions || !_selectedCategory) return;
    [self fetchFunctionsForCategory:_selectedCategory silent:YES];
}
-(void)functionsPullRefresh:(UIRefreshControl*)rc {
    [ZENIconCache() removeAllObjects];
    [_prefetchedCategories removeAllObjects];
    [_prefetchedFunctions removeAllObjects];
    [self loadConfig];
    [self refreshAllOnlineContent];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [rc endRefreshing];
    });
}

#pragma mark - Compact premium HUD

-(void)showZenHUD:(NSString*)text {
    UIView *hud = [UIView new];
    hud.translatesAutoresizingMaskIntoConstraints = NO;
    hud.backgroundColor = [ZENTheme black12];
    hud.layer.cornerRadius = 20;
    hud.layer.borderWidth = 1.0;
    hud.layer.borderColor = [ZENTheme hairlineStrong].CGColor;
    hud.layer.shadowColor = [ZENTheme silver].CGColor;
    hud.layer.shadowOpacity = 0.28;
    hud.layer.shadowRadius = 16;
    hud.layer.shadowOffset = CGSizeZero;
    hud.alpha = 0;
    hud.transform = CGAffineTransformMakeScale(0.9, 0.9);

    UIImageView *ic = [UIImageView new];
    ic.translatesAutoresizingMaskIntoConstraints = NO;
    ic.image = [UIImage systemImageNamed:@"checkmark.circle.fill"];
    ic.tintColor = [ZENTheme silver];
    ic.contentMode = UIViewContentModeScaleAspectFit;

    UILabel *l = [UILabel new];
    l.translatesAutoresizingMaskIntoConstraints = NO;
    l.text = text;
    l.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightBlack];
    l.textColor = [ZENTheme silverHi];
    l.textAlignment = NSTextAlignmentCenter;

    UIStackView *st = [[UIStackView alloc] initWithArrangedSubviews:@[ic, l]];
    st.translatesAutoresizingMaskIntoConstraints = NO;
    st.axis = UILayoutConstraintAxisHorizontal;
    st.spacing = 9;
    st.alignment = UIStackViewAlignmentCenter;
    [hud addSubview:st];
    [ic.widthAnchor constraintEqualToConstant:20].active = YES;
    [ic.heightAnchor constraintEqualToConstant:20].active = YES;
    [st.topAnchor constraintEqualToAnchor:hud.topAnchor constant:12].active = YES;
    [st.bottomAnchor constraintEqualToAnchor:hud.bottomAnchor constant:-12].active = YES;
    [st.leadingAnchor constraintEqualToAnchor:hud.leadingAnchor constant:18].active = YES;
    [st.trailingAnchor constraintEqualToAnchor:hud.trailingAnchor constant:-18].active = YES;

    [self.view addSubview:hud];
    [NSLayoutConstraint activateConstraints:@[
        [hud.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [hud.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor constant:-60],
        [hud.leadingAnchor constraintGreaterThanOrEqualToAnchor:self.view.leadingAnchor constant:40],
        [hud.trailingAnchor constraintLessThanOrEqualToAnchor:self.view.trailingAnchor constant:-40],
    ]];
    [self.view layoutIfNeeded];

    UIImpactFeedbackGenerator *hz = [[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleLight];
    [hz impactOccurred];

    [UIView animateWithDuration:0.32 delay:0 usingSpringWithDamping:0.7 initialSpringVelocity:0.6 options:0 animations:^{
        hud.alpha = 1;
        hud.transform = CGAffineTransformIdentity;
    } completion:nil];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [UIView animateWithDuration:0.25 animations:^{
            hud.alpha = 0;
            hud.transform = CGAffineTransformMakeScale(0.94, 0.94);
        } completion:^(BOOL f){ [hud removeFromSuperview]; }];
    });
}

#pragma mark - ON/OFF Function Toggle Engine

-(void)reloadFunctionRows {
    if ([NSThread isMainThread]) {
        [_tv reloadData];
    } else {
        dispatch_async(dispatch_get_main_queue(), ^{ [self->_tv reloadData]; });
    }
}

-(void)setCellStatus:(NSString*)st color:(UIColor*)c atIP:(NSIndexPath*)ip {
    UITableViewCell *raw = [_tv cellForRowAtIndexPath:ip];
    if ([raw isKindOfClass:ZENSlotCell.class]) [(ZENSlotCell*)raw setStatus:st color:c];
    else if ([raw isKindOfClass:ZENPhotoCell.class]) [(ZENPhotoCell*)raw setStatus:st color:c];
}

-(void)finishToggleBusy {
    _toggleBusy = NO;
    _busyKey = nil;
    _busyRequestedOn = NO;
}

// Applies a function patch into `dir` (download -> decrypt -> backup -> write ->
// verify). Completion is always delivered on the main queue with honest success.
-(void)applySlot:(ZENSlot*)slot opt:(NSInteger)opt dir:(NSString*)dir ip:(NSIndexPath*)ip completion:(void(^)(BOOL ok, NSString *diag, NSString *errMsg))completion {
    [self setCellStatus:@"Downloading..." color:[UIColor systemYellowColor] atIP:ip];
    NSString *autoUrl = [self zenSlotDownloadURL:slot opt:opt];
    NSURL *autoNSURL = autoUrl.length ? [NSURL URLWithString:autoUrl] : nil;
    if (!autoNSURL) {
        if (completion) completion(NO, nil, @"No download link");
        return;
    }
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:autoNSURL];
    [req setCachePolicy:NSURLRequestReloadIgnoringLocalCacheData];
    req.timeoutInterval = 20.0;
    ZENSignRequest(req, ZENGetHWID());
    NSString *cDir = dir;
    NSString *mode = self.selectedGameMode ?: @"FFTH";

    void (^handleResult)(NSURL*, NSURLResponse*, NSError*) = ^(NSURL *tmp, NSURLResponse *resp, NSError *err) {
        NSHTTPURLResponse *hr = [resp isKindOfClass:NSHTTPURLResponse.class] ? (NSHTTPURLResponse*)resp : nil;
        if (!tmp || err || (hr && hr.statusCode != 200)) {
            NSString *msg = (hr && hr.statusCode != 200) ? [NSString stringWithFormat:@"Server %ld", (long)hr.statusCode] : @"Download failed";
            dispatch_async(dispatch_get_main_queue(), ^{ if (completion) completion(NO, nil, msg); });
            return;
        }
        NSString *fn = hr.allHeaderFields[@"X-File-Name"] ?: hr.allHeaderFields[@"x-file-name"] ?: slot.fileName ?: @"file";
        BOOL isZip = [fn.lowercaseString hasSuffix:@".zip"] || [slot.fileName.lowercaseString hasSuffix:@".zip"];
        NSData *data = ZENDecryptPayload([NSData dataWithContentsOfURL:tmp], hr);

        // All file mutations run on the serial file queue so a launch cleanup can
        // never race a new apply.
        dispatch_async(ZENFileOpQueue(), ^{
            NSFileManager *fm = NSFileManager.defaultManager;
            ZENEnsureDirGranted(cDir);
            NSString *dest = [cDir stringByAppendingPathComponent:fn];
            NSString *writeErrMsg = nil;
            NSString *writeDiag = nil;
            NSError *writeErr = nil;
            BOOL ok = NO;

            if (isZip && data && data.length > 22) {
                NSString *tmpZipPath = [NSTemporaryDirectory() stringByAppendingPathComponent:[NSString stringWithFormat:@"temp_inject_%ld.zip", (long)slot.slotId]];
                [data writeToFile:tmpZipPath atomically:YES];
                ok = ZENExtractZipFileWithBackup(tmpZipPath, cDir, mode, opt, slot.slotId);
                if (ok) writeDiag = [NSString stringWithFormat:@"zip %@", ZENContainerTagForPath(cDir)];
                [fm removeItemAtPath:tmpZipPath error:nil];
            } else if ([fn.lowercaseString hasPrefix:@"assetindexer"] && data.length >= 7 && memcmp(data.bytes, "UnityFS", 7) != 0) {
                ok = NO;
                writeErrMsg = @"Decrypt failed (bad header)";
            } else {
                ZENBackupOriginalFileIfNeeded(dest, mode, opt, slot.slotId);
                if (data && data.length > 0) {
                    ok = ZENWriteDataToTarget(dest, data, &writeDiag, &writeErrMsg);
                    if (ok && FFWorseQuerySupported()) {
                        NSData *rb = wq_read(dest, data.length + 4096, nil);
                        if (!rb || ![rb isEqualToData:data]) {
                            wq_delete(dest, nil);
                            ok = wq_create_file(dest, data, &writeErrMsg);
                            if (ok) {
                                rb = wq_read(dest, data.length + 4096, nil);
                                if (!rb || ![rb isEqualToData:data]) {
                                    ok = NO;
                                    writeErrMsg = [NSString stringWithFormat:@"Verify mismatch (%lu/%lu)", (unsigned long)rb.length, (unsigned long)data.length];
                                }
                            }
                        }
                    }
                    if (ok) chmod(dest.UTF8String, 0666);
                } else if (FFWorseQuerySupported() && tmp.path.length > 0) {
                    ok = wq_write_from_file(dest, tmp.path, &writeErrMsg) || wq_create_file_from(dest, tmp.path, &writeErrMsg);
                    if (ok) writeDiag = [NSString stringWithFormat:@"file %@", ZENContainerTagForPath(dest)];
                } else {
                    if ([fm fileExistsAtPath:dest]) [fm removeItemAtPath:dest error:nil];
                    ok = [fm moveItemAtURL:tmp toURL:[NSURL fileURLWithPath:dest] error:&writeErr];
                    if (!ok) writeErrMsg = writeErr.localizedDescription ?: @"Write failed";
                }
            }
            if (!ok && slot.slotId > 0) {
                // Roll back any partial write (e.g. multi-file zip) so a failed
                // apply never leaves modified game files behind an OFF switch.
                ZENRestoreOriginalFilesForSlot(mode, opt, slot.slotId, NULL);
            }
            if (!ok && !writeErrMsg.length) writeErrMsg = @"Write failed";
            dispatch_async(dispatch_get_main_queue(), ^{
                if (completion) completion(ok, writeDiag, ok ? nil : writeErrMsg);
            });
        });
    };

    [[ZENSecureSession() downloadTaskWithRequest:req completionHandler:^(NSURL *tmp, NSURLResponse *resp, NSError *err) {
        NSHTTPURLResponse *hr = [resp isKindOfClass:NSHTTPURLResponse.class] ? (NSHTTPURLResponse*)resp : nil;
        if ((!tmp || err || (hr && hr.statusCode != 200)) && slot.fileUrl.length > 0) {
            NSString *fallbackUrl = slot.fileUrl;
            if ([fallbackUrl containsString:@"YOUR_SERVER_IP"]) {
                fallbackUrl = [fallbackUrl stringByReplacingOccurrencesOfString:@"http://YOUR_SERVER_IP:YOUR_PORT" withString:kServerBase];
                fallbackUrl = [fallbackUrl stringByReplacingOccurrencesOfString:@"http://YOUR_SERVER_IP:YOUR_PORT" withString:kServerBase];
                fallbackUrl = [fallbackUrl stringByReplacingOccurrencesOfString:@"http://YOUR_SERVER_IP" withString:kServerBase];
            }
            NSURL *fbURL = [NSURL URLWithString:fallbackUrl];
            if (fbURL) {
                NSMutableURLRequest *req2 = [NSMutableURLRequest requestWithURL:fbURL];
                [req2 setCachePolicy:NSURLRequestReloadIgnoringLocalCacheData];
                req2.timeoutInterval = 20.0;
                ZENSignRequest(req2, ZENGetHWID());
                [[ZENSecureSession() downloadTaskWithRequest:req2 completionHandler:handleResult] resume];
                return;
            }
        }
        handleResult(tmp, resp, err);
    }] resume];
}

-(void)resolveTargetDirForSlot:(ZENSlot*)slot completion:(void(^)(NSString *dir, NSString *errMsg))completion {
    NSString *relPath = @"";
    BOOL isMax = [self.selectedGameMode isEqualToString:@"FFMAX"];
    if (isMax) {
        if (slot.ffmaxPath.length > 0) {
            relPath = slot.ffmaxPath;
        } else if (slot.ffthPath.length > 0) {
            relPath = [slot.ffthPath stringByReplacingOccurrencesOfString:@"com.dts.freefireth" withString:@"com.dts.freefiremax"];
        } else {
            relPath = slot.subPath ?: @"";
        }
    } else {
        if (slot.ffthPath.length > 0) {
            relPath = slot.ffthPath;
        } else if (slot.ffmaxPath.length > 0) {
            relPath = [slot.ffmaxPath stringByReplacingOccurrencesOfString:@"com.dts.freefiremax" withString:@"com.dts.freefireth"];
        } else {
            relPath = slot.subPath ?: @"";
        }
    }
    if (!relPath.length) {
        if (completion) completion(nil, @"No target path for this function");
        return;
    }
    NSString *mode = self.selectedGameMode;
    if (!mode.length) {
        if (completion) completion(nil, @"Select a game first");
        return;
    }
    __weak ZENMainVC *ws = self;
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
        __strong ZENMainVC *sv = ws;
        NSString *td = nil;
        if (sv) {
            td = [sv targetPathForSubPath:relPath gameMode:mode];
            if (!td.length && ZENScanInProgress) {
                for (int i = 0; i < 20 && ZENScanInProgress; i++) {
                    [NSThread sleepForTimeInterval:0.5];
                    td = [sv targetPathForSubPath:relPath gameMode:mode];
                    if (td.length > 0) break;
                }
            }
        }
        NSString *errMsg = nil;
        if (!td.length) errMsg = (sv && sv.lastTargetError.length) ? sv.lastTargetError : @"Target grant failed";
        dispatch_async(dispatch_get_main_queue(), ^{
            if (completion) completion(td, errMsg);
        });
    });
}

-(void)performLegacyCppCleanup:(ZENSlot*)slot opt:(NSInteger)opt key:(NSString*)key mode:(NSString*)mode {
    __weak ZENMainVC *ws = self;
    NSString *modeC = mode ?: @"FFTH";
    dispatch_async(ZENFileOpQueue(), ^{
        __strong ZENMainVC *sv = ws; if (!sv) return;
        NSFileManager *fm = NSFileManager.defaultManager;
        NSArray<NSArray<NSString*>*> *targets = @[
            @[@"com.dts.freefireth/Documents", @"FFTH"],
            @[@"com.dts.freefiremax/Documents", @"FFMAX"]
        ];
        NSArray<NSString*> *targetFiles = @[@"Assembly-CSharp-patch.bytes", @"localConfig.json"];
        NSInteger cleaned = 0;
        NSInteger failed = 0;
        for (NSArray<NSString*> *t in targets) {
            NSString *folder = [sv targetPathForSubPath:t[0] gameMode:t[1]];
            if (!folder.length) continue;
            for (NSString *fName in targetFiles) {
                NSString *filePath = [folder stringByAppendingPathComponent:fName];
                if (![fm fileExistsAtPath:filePath]) continue;
                // Back the original up so OFF (or the next launch) restores it.
                ZENBackupOriginalFileIfNeeded(filePath, modeC, opt, slot.slotId);
                BOOL removed = NO;
                if (FFWorseQuerySupported()) removed = wq_delete(filePath, nil);
                if (!removed) removed = [fm removeItemAtPath:filePath error:nil];
                if (removed || ![fm fileExistsAtPath:filePath]) cleaned++;
                else failed++;
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong ZENMainVC *sv2 = ws; if (!sv2) return;
            [sv2 finishToggleBusy];
            if (failed > 0) {
                [sv2 reloadFunctionRows];
                [sv2 showZenHUD:@"CLEANUP FAILED"];
                return;
            }
            [sv2 setSlotActive:slot opt:opt active:YES];
            [sv2 reloadFunctionRows];
            [sv2 showPopup:(cleaned > 0 ? @"C++ REMOVED" : @"NO C++ FILES FOUND")];
        });
    });
}

-(void)performLegacyDnsInstall:(ZENSlot*)slot opt:(NSInteger)opt key:(NSString*)key {
    NSString *dnsStr = slot.fileUrl.length > 0 ? slot.fileUrl : [NSString stringWithFormat:@"%@/slot-file/%ld/%ld", kServerBase, (long)opt, (long)slot.slotId];
    NSURL *dnsURL = [NSURL URLWithString:dnsStr];
    if (!dnsURL) {
        [self finishToggleBusy];
        [self reloadFunctionRows];
        [self showZenHUD:@"NO DNS LINK"];
        return;
    }
    __weak ZENMainVC *ws = self;
    [[UIApplication sharedApplication] openURL:dnsURL options:@{} completionHandler:^(BOOL success) {
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong ZENMainVC *sv = ws; if (!sv) return;
            [sv finishToggleBusy];
            if (!success) {
                [sv reloadFunctionRows];
                [sv showZenHUD:@"COULD NOT OPEN DNS LINK"];
                return;
            }
            [sv setSlotActive:slot opt:opt active:YES];
            [sv reloadFunctionRows];
            [sv showPopup:@"DNS PROFILE OPENED"];
        });
    }];
}

-(void)performRestoreForKey:(NSString*)key slot:(ZENSlot*)slot opt:(NSInteger)opt mode:(NSString*)mode {
    NSInteger slotId = slot.slotId;
    NSString *modeC = mode ?: @"FFTH";
    __weak ZENMainVC *ws = self;
    dispatch_async(ZENFileOpQueue(), ^{
        NSInteger cnt = 0;
        ZENRestoreResult res = ZENRestoreOriginalFilesForSlot(modeC, opt, slotId, &cnt);
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong ZENMainVC *sv = ws; if (!sv) return;
            [sv finishToggleBusy];
            BOOL isLegacySynthetic = NO;
            if (!slot.v2Id.length) {
                NSString *up = slot.name.uppercaseString;
                isLegacySynthetic = ([up containsString:@"DNS"] || [up containsString:@"C++"] || [up containsString:@"REMOVE"] || [up containsString:@"DISABLE"]);
            }
            if (res == ZENRestoreResultFailed) {
                // Restore failed: keep the function ON so the UI matches the files on disk.
                [sv reloadFunctionRows];
                [sv showZenHUD:@"RESTORE FAILED - RETRY"];
                return;
            }
            if (res == ZENRestoreResultNothing && !isLegacySynthetic) {
                // Active function without a usable backup: never pretend the original
                // was restored. Keep it ON so the user can retry instead of showing OFF.
                [sv reloadFunctionRows];
                [sv showZenHUD:@"RESTORE FAILED - BACKUP MISSING"];
                return;
            }
            [sv setSlotActive:slot opt:opt active:NO];
            [sv reloadFunctionRows];
            if (res == ZENRestoreResultRestored) {
                ZENPlay(@"remove");
                [sv showPopup:@"ORIGINAL RESTORED"];
            } else if (isLegacySynthetic && [slot.name.uppercaseString containsString:@"DNS"]) {
                ZENPlay(@"remove");
                [sv showZenHUD:@"REMOVE DNS PROFILE IN SETTINGS"];
            } else {
                ZENPlay(@"remove");
                [sv showZenHUD:@"OFF"];
            }
        });
    });
}

-(void)resolveAndApply:(ZENSlot*)slot opt:(NSInteger)opt key:(NSString*)key ip:(NSIndexPath*)ip mode:(NSString*)mode {
    NSString *sUpper = slot.name.uppercaseString;
    // Legacy-only synthetic actions (never present in dashboard v2 functions).
    if (!slot.v2Id.length && ([sUpper containsString:@"C++"] || [sUpper containsString:@"REMOVE C++"] || [sUpper containsString:@"DISABLE C++"])) {
        [self performLegacyCppCleanup:slot opt:opt key:key mode:mode];
        return;
    }
    if (!slot.v2Id.length && ([sUpper containsString:@"DNS"] || [sUpper containsString:@"INSTALL DNS"])) {
        [self performLegacyDnsInstall:slot opt:opt key:key];
        return;
    }
    __weak ZENMainVC *ws = self;
    [self resolveTargetDirForSlot:slot completion:^(NSString *dir, NSString *errMsg) {
        __strong ZENMainVC *sv = ws; if (!sv) return;
        if (!dir.length) {
            [sv finishToggleBusy];
            [sv reloadFunctionRows];
            NSString *failMsg = errMsg.length ? errMsg : @"Target grant failed";
            [sv showZenHUD:failMsg];
            if (!ZENShowDiagnosticIfNeeded(sv, failMsg)) ZENMaybePromptCarrierPicker(sv, failMsg);
            return;
        }
        if (![[NSFileManager defaultManager] fileExistsAtPath:dir]) {
            [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
            if (!slot.v2Id.length) wq_create_dir(dir, nil);
        }
        [sv applySlot:slot opt:opt dir:dir ip:ip completion:^(BOOL ok, NSString *diag, NSString *applyErr) {
            __strong ZENMainVC *sv2 = ws; if (!sv2) return;
            [sv2 finishToggleBusy];
            if (!ok) {
                [sv2 reloadFunctionRows];
                [sv2 showZenHUD:(applyErr.length ? applyErr : @"APPLY FAILED")];
                return;
            }
            [sv2 setSlotActive:slot opt:opt active:YES];
            [sv2 reloadFunctionRows];
            BOOL isBypass = [slot.name.uppercaseString containsString:@"BYPASS"] || [slot.name.uppercaseString containsString:@"REMOVE"];
            ZENPlaySlotSound(slot.soundUrl, opt, slot.slotId, isBypass);
            [sv2 showPopup:slot.name];
        }];
    }];
}

-(void)performApplyOn:(ZENSlot*)slot opt:(NSInteger)opt key:(NSString*)key ip:(NSIndexPath*)ip mode:(NSString*)mode {
    __weak ZENMainVC *ws = self;
    NSString *modeC = mode ?: @"FFTH";
    // Single-active invariant: restore whichever function is currently ON before
    // applying the new one. If that restore fails, abort and leave the old one ON.
    NSString *prevKey = [self activeSlotKey];
    if (prevKey.length && ![prevKey isEqualToString:key]) {
        NSArray<NSString*> *pp = [prevKey componentsSeparatedByString:@":"];
        NSString *prevMode = (pp.count == 3 && pp[0].length) ? pp[0] : modeC;
        NSInteger prevOpt = (pp.count == 3) ? pp[1].integerValue : 0;
        NSInteger prevSlot = (pp.count == 3) ? pp[2].integerValue : 0;
        if (prevOpt > 0 && prevSlot > 0) {
            dispatch_async(ZENFileOpQueue(), ^{
                NSInteger cnt = 0;
                // Restore the previous function in the game mode it was applied to.
                ZENRestoreResult pres = ZENRestoreOriginalFilesForSlot(prevMode, prevOpt, prevSlot, &cnt);
                dispatch_async(dispatch_get_main_queue(), ^{
                    __strong ZENMainVC *sv = ws; if (!sv) return;
                    if (pres != ZENRestoreResultRestored) {
                        // Could not verify the previous patch was removed: abort and
                        // keep the old function ON so the UI matches disk state.
                        [sv finishToggleBusy];
                        [sv reloadFunctionRows];
                        [sv showZenHUD:@"TURN OFF CURRENT FIRST"];
                        return;
                    }
                    // Previous function is now OFF; reflect it and continue with B.
                    [[sv activeSlotKeys] removeAllObjects];
                    [sv reloadFunctionRows];
                    [sv resolveAndApply:slot opt:opt key:key ip:ip mode:modeC];
                });
            });
            return;
        }
        // Malformed active key: never silently drop an unverified patch.
        [self finishToggleBusy];
        [self reloadFunctionRows];
        [self showZenHUD:@"TURN OFF CURRENT FIRST"];
        return;
    }
    [self resolveAndApply:slot opt:opt key:key ip:ip mode:mode];
}

-(void)handleToggleRequest:(BOOL)wantOn slot:(ZENSlot*)slot opt:(NSInteger)opt ip:(NSIndexPath*)ip {
    if (!slot) return;
    if (_toggleBusy) {
        [self reloadFunctionRows];
        [self showZenHUD:@"PLEASE WAIT"];
        return;
    }
    BOOL active = [self isSlotActive:slot opt:opt];
    if (wantOn == active) {
        [self reloadFunctionRows];
        return;
    }
    if (slot.locked) {
        [self reloadFunctionRows];
        [self showZenHUD:@"LOCKED"];
        return;
    }
    NSString *key = [self slotStateKey:slot opt:opt];
    NSString *mode = self.selectedGameMode ?: @"FFTH";

    _toggleBusy = YES;
    _busyKey = key;
    _busyRequestedOn = wantOn;
    [self reloadFunctionRows];

    if (!wantOn) {
        ZENPlay(@"remove");
        [self performRestoreForKey:key slot:slot opt:opt mode:mode];
        return;
    }
    [self performApplyOn:slot opt:opt key:key ip:ip mode:mode];
}

-(void)showPopup:(NSString*)name{
    UIWindow*win=[UIApplication sharedApplication].keyWindow;
    if(!win) win=[UIApplication sharedApplication].windows.firstObject;
    CGFloat screenW = [UIScreen mainScreen].bounds.size.width;
    if (screenW <= 0) screenW = self.view.bounds.size.width;
    if (screenW <= 0) screenW = 375;
    
    CGFloat w = 210, h = 44;
    CGFloat rightX = screenW - w - 14;
    BOOL isRestore = [name.uppercaseString containsString:@"RESTORE"] || [name.uppercaseString containsString:@"CLEAN"];
    UIColor *accent = isRestore ? ZENGreen : ZENRed;
    
    UIView*p = [UIView new];
    p.frame = CGRectMake(screenW + 30, 52, w, h);
    p.backgroundColor = [ZENTheme black12];
    p.layer.cornerRadius = 14;
    p.layer.borderWidth = 1.2;
    p.layer.borderColor = [accent colorWithAlphaComponent:0.75].CGColor;
    p.layer.shadowColor = accent.CGColor;
    p.layer.shadowRadius = 12;
    p.layer.shadowOpacity = 0.45;
    p.layer.shadowOffset = CGSizeZero;
    
    UIView *bar = [[UIView alloc] initWithFrame:CGRectMake(8, 9, 3.5, h - 18)];
    bar.backgroundColor = accent;
    bar.layer.cornerRadius = 1.75;
    [p addSubview:bar];

    UIImageView *ico = [[UIImageView alloc] initWithFrame:CGRectMake(18, 11, 22, 22)];
    ico.image = [UIImage systemImageNamed:isRestore ? @"checkmark.shield.fill" : @"bolt.circle.fill"];
    ico.tintColor = isRestore ? ZENGreen : [ZENTheme silver];
    ico.contentMode = UIViewContentModeScaleAspectFit;
    [p addSubview:ico];
    
    UILabel*n = [[UILabel alloc] initWithFrame:CGRectMake(46, 6, w - 56, 16)];
    n.text = name.uppercaseString;
    n.font = [UIFont systemFontOfSize:11 weight:UIFontWeightBlack];
    n.textColor = [ZENTheme silverHi];
    [p addSubview:n];
    
    UILabel*a = [[UILabel alloc] initWithFrame:CGRectMake(46, 23, w - 56, 14)];
    a.text = isRestore ? @"COMPLETED" : @"ACTIVATED";
    a.font = [UIFont monospacedSystemFontOfSize:8.5 weight:UIFontWeightBold];
    a.textColor = ZENGreen;
    [p addSubview:a];
    
    [win addSubview:p];
    
    [UIView animateWithDuration:.30 delay:0 usingSpringWithDamping:.72 initialSpringVelocity:.6 options:0 animations:^{
        p.frame = CGRectMake(rightX, 52, w, h);
    } completion:^(BOOL f){
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 1800 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
            [UIView animateWithDuration:.24 animations:^{
                p.frame = CGRectMake(screenW + 30, 52, w, h);
                p.alpha = 0;
            } completion:^(BOOL ff){
                [p removeFromSuperview];
            }];
        });
    }];
}
// ── TableView ─────────────────────────────────────────────────────
-(NSInteger)tableView:(UITableView*)tv numberOfRowsInSection:(NSInteger)s{return(NSInteger)self.currentSlots.count;}
-(UITableViewCell*)tableView:(UITableView*)tv cellForRowAtIndexPath:(NSIndexPath*)ip{
    if (ip.row >= (NSInteger)self.currentSlots.count) return [UITableViewCell new];
    ZENSlot *slot = self.currentSlots[ip.row];
    NSInteger opt = [self optForCurrentTab];
    NSString *key = [self slotStateKey:slot opt:opt];
    BOOL active = [self isSlotActive:slot opt:opt];
    BOOL busyHere = _toggleBusy && [_busyKey isEqualToString:key];
    BOOL busyOther = _toggleBusy && !busyHere;
    BOOL shownOn = busyHere ? _busyRequestedOn : active;
    __weak ZENMainVC *ws = self;
    NSIndexPath *cIP = ip;

    if (_tab == 2) {
        ZENPhotoCell *cell = [tv dequeueReusableCellWithIdentifier:@"ZPC"];
        if (!cell) cell = [[ZENPhotoCell alloc] initWithStyle:0 reuseIdentifier:@"ZPC"];
        [cell configure:slot idx:ip.row];
        [cell setToggleOn:shownOn];
        if (busyHere) {
            [cell setStatus:(_busyRequestedOn ? @"Applying patch..." : @"Restoring original...") color:[UIColor systemYellowColor]];
            [cell setBusy:YES];
        } else {
            [cell setStatus:(active ? @"ON - ACTIVE" : (slot.locked ? @"Locked" : @"OFF - READY")) color:(active ? ZENGreen : (slot.locked ? [ZENTheme danger] : [ZENTheme silverMid]))];
            [cell setBusy:busyOther];
        }
        cell.onToggle = ^(BOOL on) {
            __strong ZENMainVC *svc = ws; if (!svc) return;
            [svc handleToggleRequest:on slot:slot opt:opt ip:cIP];
        };
        return cell;
    }

    ZENSlotCell *cell = [tv dequeueReusableCellWithIdentifier:@"ZC"];
    if (!cell) cell = [[ZENSlotCell alloc] initWithStyle:0 reuseIdentifier:@"ZC"];
    [cell configure:slot idx:ip.row];
    [cell setToggleOn:shownOn];
    if (busyHere) {
        [cell setStatus:(_busyRequestedOn ? @"Applying patch..." : @"Restoring original...") color:[UIColor systemYellowColor]];
        [cell setBusy:YES];
    } else {
        [cell setStatus:(active ? @"ON - ACTIVE" : (slot.locked ? @"RESTRICTED" : @"OFF - READY")) color:(active ? ZENGreen : (slot.locked ? [ZENTheme danger] : [ZENTheme silverMid]))];
        [cell setBusy:busyOther];
    }
    cell.onToggle = ^(BOOL on) {
        __strong ZENMainVC *svc = ws; if (!svc) return;
        [svc handleToggleRequest:on slot:slot opt:opt ip:cIP];
    };
    return cell;
}
-(CGFloat)tableView:(UITableView*)tv heightForRowAtIndexPath:(NSIndexPath*)ip{return _tab==2?240:82;}
-(CGFloat)tableView:(UITableView*)tv heightForFooterInSection:(NSInteger)s{return 6;}
-(UIView*)tableView:(UITableView*)tv viewForFooterInSection:(NSInteger)s{UIView*v=[UIView new];v.backgroundColor=UIColor.clearColor;return v;}
// ── Remove/Restore ────────────────────────────────────────────────
-(void)rmTap:(UIButton*)b{
    ZENPlay(@"remove");
    NSInteger opt=b.tag;
    NSString*rmName=opt==1?(_cfg.rm1Name?:@"Restore 1"):(_cfg.rm2Name?:@"Restore 2");
    UIAlertController*ac=[UIAlertController alertControllerWithTitle:rmName
        message:@"Restore original file?" preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:@"Restore" style:UIAlertActionStyleDestructive handler:^(UIAlertAction*a){
        NSString*url=[NSString stringWithFormat:@"%@/restore/%ld",kServerBase,(long)opt];
        NSMutableURLRequest*req=[NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
        [req setCachePolicy:NSURLRequestReloadIgnoringLocalCacheData];
        req.timeoutInterval = 20.0;
        ZENSignRequest(req, ZENGetHWID());
        [[ZENSecureSession()downloadTaskWithRequest:req completionHandler:^(NSURL*tmp,NSURLResponse*resp,NSError*err){
            if(!tmp||err){return;}
            NSHTTPURLResponse*hr=(NSHTTPURLResponse*)resp;if(hr.statusCode!=200)return;
            NSString*fn=hr.allHeaderFields[@"X-File-Name"]?:@"file";
            NSString*base=[self mcmBase];
            NSString*ffth=opt==1?self->_cfg.rm1ffth:self->_cfg.rm2ffth;
            NSString*ffmax=opt==1?self->_cfg.rm1ffmax:self->_cfg.rm2ffmax;
            NSFileManager*fm=NSFileManager.defaultManager;
            NSData*data=ZENDecryptPayload([NSData dataWithContentsOfURL:tmp], hr);
            if(!data)return;
            for(NSString*pp in @[ffth,ffmax]){
                if(!pp.length)continue;
                NSString *targetMode = [pp containsString:@"max"] ? @"FFMAX" : @"FFTH";
                NSString *dir = [self targetPathForSubPath:pp gameMode:targetMode];
                ZENWriteDataToTarget([dir stringByAppendingPathComponent:fn], data, nil, nil);
            }
            dispatch_async(dispatch_get_main_queue(),^{
                UIAlertController*ok=[UIAlertController alertControllerWithTitle:@"Restored"
                    message:@"Original file restored" preferredStyle:UIAlertControllerStyleAlert];
                [ok addAction:[UIAlertAction actionWithTitle:@"OK" style:0 handler:nil]];
                UIViewController*top=[UIApplication sharedApplication].keyWindow.rootViewController;
                while(top.presentedViewController)top=top.presentedViewController;
                [top presentViewController:ok animated:YES completion:nil];
            });
        }]resume];
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:ac animated:YES completion:nil];
}
-(void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    [self updateTabIndicatorAnimated:NO];
}
-(void)updateTabIndicatorAnimated:(BOOL)anim {
    if (!_tabIndicator || !_tabBar || _navSel < 0 || _navSel >= (NSInteger)_tabBtns.count) return;
    UIButton *targetBtn = _tabBtns[_navSel];
    if (targetBtn.hidden) return;
    [_tabBar layoutIfNeeded];
    CGRect f = [_tabBar convertRect:targetBtn.bounds fromView:targetBtn];
    if (f.size.width <= 0) return;
    if (anim) {
        [UIView animateWithDuration:0.30 delay:0 usingSpringWithDamping:0.78 initialSpringVelocity:0.5 options:UIViewAnimationOptionCurveEaseOut animations:^{
            self->_tabIndicator.frame = f;
        } completion:nil];
    } else {
        _tabIndicator.frame = f;
    }
}
-(NSString*)categoryTitleForTab:(NSInteger)tab {
    switch (tab) {
        case 0: return _cfg.opt1Name.length ? _cfg.opt1Name.uppercaseString : @"AIMS";
        case 1: return _cfg.opt4Name.length ? _cfg.opt4Name.uppercaseString : @"LOCATION";
        case 2: return _cfg.opt3Name.length ? _cfg.opt3Name.uppercaseString : @"MOD SKINS";
        case 3: return _cfg.opt5Name.length ? _cfg.opt5Name.uppercaseString : @"EXTRA";
        default: return @"FUNCTIONS";
    }
}
-(BOOL)isCategoryLocked:(NSInteger)tab {
    if (!_cfg) return NO;
    switch (tab) {
        case 0: return _cfg.opt1Locked;
        case 1: return _cfg.opt4Locked;
        case 2: return _cfg.opt3Locked;
        case 3: return _cfg.opt5Locked;
        default: return NO;
    }
}
// Maps a backend category slug onto the legacy option index used by the
// injection pipeline (AIMS->opt1, LOCATION->opt4, MOD SKINS->opt3, EXTRA->opt5).
-(NSInteger)tabForCategorySlug:(NSString*)slug {
    NSString *s = slug.lowercaseString;
    if ([s containsString:@"aim"]) return 0;
    if ([s containsString:@"location"] || [s containsString:@"map"]) return 1;
    if ([s containsString:@"skin"] || [s containsString:@"mod"]) return 2;
    if ([s containsString:@"extra"] || [s containsString:@"misc"]) return 3;
    return 0;
}
-(void)selectCategoryTab:(NSInteger)idx {
    _tab = MAX(0, MIN(idx, 3));
    if (_secTitleLbl) _secTitleLbl.text = [self categoryTitleForTab:_tab];
    if (_methodBtn) _methodBtn.hidden = (_screen != ZENScreenFunctions || _tab != 0);
    [_tv reloadData];
}
-(NSDictionary*)currentGameDict {
    for (NSDictionary *g in _v2Games) {
        if ([g[@"slug"] isKindOfClass:NSString.class] && _currentGameSlug.length &&
            [g[@"slug"] isEqualToString:_currentGameSlug]) return g;
    }
    return _v2Games.firstObject;
}
-(NSString*)currentGameTitle {
    NSDictionary *g = [self currentGameDict];
    if ([g[@"name"] isKindOfClass:NSString.class] && [g[@"name"] length]) return g[@"name"];
    return [self.selectedGameMode isEqualToString:@"FFMAX"] ? @"FREE FIRE MAX" : @"FREE FIRE";
}
-(void)updateNavButtons {
    for (NSInteger i = 0; i < (NSInteger)_tabBtns.count; i++) {
        UIButton *b = _tabBtns[i];
        BOOL sel = (i == _navSel);
        for (UIView *v in b.subviews) {
            if ([v isKindOfClass:UIImageView.class]) {
                ((UIImageView*)v).tintColor = sel ? [ZENTheme onAccent] : [ZENTheme silverMute];
            } else if ([v isKindOfClass:UILabel.class]) {
                ((UILabel*)v).textColor = sel ? [ZENTheme onAccent] : [ZENTheme silverMute];
            }
        }
    }
}
-(void)updateTopBarForScreen:(NSInteger)screen {
    BOOL canBack = (screen == ZENScreenGame || screen == ZENScreenFunctions);
    _drillBar.hidden = !canBack;
    _drillH.constant = canBack ? 44 : 0;
    _topBackBtn.hidden = !canBack;

    NSString *title = @"";
    NSString *sub = @"";
    if (screen == ZENScreenGame) {
        NSDictionary *g = [self currentGameDict];
        title = ([g[@"name"] isKindOfClass:NSString.class] && [g[@"name"] length]) ? g[@"name"] : @"SELECT GAME";
        sub = @"CHOOSE A CATEGORY";
    } else if (screen == ZENScreenFunctions) {
        title = [self categoryTitleForTab:_tab];
        sub = [self currentGameTitle];
    } else if (screen == ZENScreenAccount) {
        title = @"ACCOUNT";
        sub = @"PROFILE · LICENSE · ACTIONS";
    } else if (screen == ZENScreenSettings) {
        title = @"SETTINGS";
        sub = @"APPEARANCE · NOTIFICATIONS · INFO";
    }
    _topTitle.text = title;
    _topSub.text = sub;
}
-(void)showScreen:(NSInteger)screen animated:(BOOL)animated {
    BOOL isHome = (screen == ZENScreenHome);
    BOOL isGame = (screen == ZENScreenGame);
    BOOL isFn   = (screen == ZENScreenFunctions);
    BOOL isAcc  = (screen == ZENScreenAccount);
    BOOL isSet  = (screen == ZENScreenSettings);

    _screen = screen;
    _homeView.hidden = !isHome;
    _gameView.hidden = !isGame;
    _tv.hidden = !isFn;
    _accountContainer.hidden = !isAcc;
    _systemView.hidden = !isSet;

    _accentBar.hidden = !isFn;
    _secTitleLbl.hidden = !isFn;
    _methodBtn.hidden = !isFn || _tab != 0;

    _detailView.hidden = YES;
    _navSel = isAcc ? 1 : (isSet ? 2 : 0);
    [self updateNavButtons];
    [self updateTopBarForScreen:screen];

    if (animated) {
        [UIView animateWithDuration:0.26 delay:0 options:UIViewAnimationOptionCurveEaseOut
                        animations:^{ [self.view layoutIfNeeded]; } completion:nil];
    } else {
        [self.view layoutIfNeeded];
    }
    [self updateTabIndicatorAnimated:animated];
    if (isFn) [_tv reloadData];
}
-(void)goHome { [self showScreen:ZENScreenHome animated:YES]; }
-(void)topBackTap {
    if (_screen == ZENScreenFunctions) [self showScreen:ZENScreenGame animated:YES];
    else if (_screen == ZENScreenGame) [self goHome];
}
-(void)navTap:(UIButton*)b {
    if (b.tag == 1) [self showScreen:ZENScreenAccount animated:YES];
    else if (b.tag == 2) [self showScreen:ZENScreenSettings animated:YES];
    else [self goHome];
}
-(void)refreshAimNote {
    [_methodBtn setTitle:@"METHOD ▸" forState:0];
}
-(void)openMethodModal {
    NSString *title = @"AIMs — APPLY METHOD";
    NSString *body = _cfg.opt1Note.length ? _cfg.opt1Note : @"1. Turn ON the desired function.\n2. Wait for the ON confirmation.\n3. Launch Free Fire and test in Training.\n4. Turn the switch OFF anytime to restore the original file.";

    UIView *bg = [[UIView alloc] initWithFrame:self.view.bounds];
    bg.backgroundColor = [UIColor colorWithWhite:0 alpha:0.75];
    bg.alpha = 0; bg.tag = 9876;

    UIView *card = [UIView new]; card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [ZENTheme black12];
    card.layer.cornerRadius = 22; card.layer.borderWidth = 1.4; card.layer.borderColor = ZENRed.CGColor;
    card.layer.shadowColor = ZENRed.CGColor; card.layer.shadowRadius = 22; card.layer.shadowOpacity = 0.50; card.layer.shadowOffset = CGSizeZero;
    [bg addSubview:card];

    UILabel *tLbl = [UILabel new]; tLbl.translatesAutoresizingMaskIntoConstraints = NO;
    tLbl.text = title; tLbl.font = [UIFont systemFontOfSize:16 weight:UIFontWeightBlack];
    tLbl.textColor = [ZENTheme silverHi]; tLbl.textAlignment = NSTextAlignmentCenter;
    [card addSubview:tLbl];

    UITextView *tv = [UITextView new]; tv.translatesAutoresizingMaskIntoConstraints = NO;
    tv.backgroundColor = [ZENTheme black08];
    tv.layer.cornerRadius = 14; tv.layer.borderWidth = 0.8; tv.layer.borderColor = [ZENRed colorWithAlphaComponent:0.4].CGColor;
    tv.textColor = [ZENTheme silverHi];
    tv.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightMedium];
    tv.text = body; tv.editable = NO; tv.textContainerInset = UIEdgeInsetsMake(12, 12, 12, 12);
    [card addSubview:tv];

    UIButton *closeBtn = [UIButton buttonWithType:UIButtonTypeSystem]; closeBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [closeBtn setTitle:@"CLOSE" forState:0];
    [closeBtn setTitleColor:[ZENTheme black05] forState:0];
    closeBtn.titleLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightBlack];
    closeBtn.backgroundColor = ZENRed; closeBtn.layer.cornerRadius = 14;
    [ZENTheme applySilverPrimaryButton:closeBtn radius:14];
    [closeBtn addTarget:self action:@selector(closeMethodModal) forControlEvents:UIControlEventTouchUpInside];
    [card addSubview:closeBtn];

    [self.view addSubview:bg];
    [NSLayoutConstraint activateConstraints:@[
        [card.centerXAnchor constraintEqualToAnchor:bg.centerXAnchor],
        [card.centerYAnchor constraintEqualToAnchor:bg.centerYAnchor],
        [card.widthAnchor constraintEqualToConstant:320],
        [tLbl.topAnchor constraintEqualToAnchor:card.topAnchor constant:20],
        [tLbl.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [tLbl.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [tv.topAnchor constraintEqualToAnchor:tLbl.bottomAnchor constant:14],
        [tv.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [tv.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [tv.heightAnchor constraintEqualToConstant:210],
        [closeBtn.topAnchor constraintEqualToAnchor:tv.bottomAnchor constant:16],
        [closeBtn.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [closeBtn.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [closeBtn.heightAnchor constraintEqualToConstant:44],
        [closeBtn.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-18],
    ]];
    [UIView animateWithDuration:0.25 animations:^{ bg.alpha = 1.0; }];
}
-(void)closeMethodModal {
    UIView *bg = [self.view viewWithTag:9876];
    if (bg) {
        [UIView animateWithDuration:0.2 animations:^{ bg.alpha = 0; } completion:^(BOOL f){ [bg removeFromSuperview]; }];
    }
}
-(void)applyOptionLocks {
    if (!_cfg) return;
    // The floating dock is pure navigation (Home / Account / Settings) and is
    // never collapsed; lock state is enforced when a category is opened and is
    // reflected on the category cards after every config refresh.
    if (_screen == ZENScreenFunctions && [self isCategoryLocked:_tab]) {
        for (NSInteger i = 0; i < 4; i++) {
            if (![self isCategoryLocked:i]) { [self selectCategoryTab:i]; break; }
        }
    }
    if (_screen == ZENScreenGame) [self reloadCategoriesList];
}
-(void)syncRemoteMediaFromConfig:(ZENConfig*)c {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    [[NSFileManager defaultManager] removeItemAtPath:[docs stringByAppendingPathComponent:@"jester_custom_bg.mp4"] error:nil];
    [[NSUserDefaults standardUserDefaults] removeObjectForKey:@"jester_bg_url"];
    for (NSString *k in c.soundUrls) {
        NSString *uStr = c.soundUrls[k];
        if (![uStr isKindOfClass:NSString.class] || !uStr.length) continue;
        NSString *udKey = [@"jester_snd_" stringByAppendingString:k];
        NSString *prev = [[NSUserDefaults standardUserDefaults] stringForKey:udKey] ?: @"";
        if ([prev isEqualToString:uStr]) continue;
        NSURL *u = [NSURL URLWithString:uStr];
        if (!u) continue;
        [[ZENSecureSession() dataTaskWithURL:u completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
            if (d.length > 64 && !e) {
                NSString *dest = [docs stringByAppendingPathComponent:[NSString stringWithFormat:@"jester_sound_%@.wav", k]];
                if ([d writeToFile:dest atomically:YES]) {
                    [[NSUserDefaults standardUserDefaults] setObject:uStr forKey:udKey];
                }
            }
        }] resume];
    }
    NSArray *allGroups = @[@[@1, c.opt1 ?: @[]], @[@3, c.opt3 ?: @[]], @[@4, c.opt4 ?: @[]], @[@5, c.opt5 ?: @[]]];
    for (NSArray *grp in allGroups) {
        NSInteger optN = [grp[0] integerValue];
        for (ZENSlot *sl in (NSArray *)grp[1]) {
            if (!sl.soundUrl.length) continue;
            NSString *ext = [sl.soundUrl.lowercaseString containsString:@".mp3"] ? @"mp3" : @"wav";
            NSString *dest = [docs stringByAppendingPathComponent:[NSString stringWithFormat:@"jester_slot_snd_%ld_%ld.%@", (long)optN, (long)sl.slotId, ext]];
            NSString *udKey = [NSString stringWithFormat:@"jester_slot_snd_url_%ld_%ld", (long)optN, (long)sl.slotId];
            NSString *prev = [[NSUserDefaults standardUserDefaults] stringForKey:udKey] ?: @"";
            if ([prev isEqualToString:sl.soundUrl] && [[NSFileManager defaultManager] fileExistsAtPath:dest]) continue;
            NSURL *su = [NSURL URLWithString:sl.soundUrl];
            if (!su) continue;
            NSMutableURLRequest *sr = [NSMutableURLRequest requestWithURL:su];
            [sr setCachePolicy:NSURLRequestReloadIgnoringLocalCacheData];
            [[ZENSecureSession() dataTaskWithRequest:sr completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
                NSInteger sc = [r isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)r).statusCode : 200;
                if (sc == 200 && d.length > 64 && !e && [d writeToFile:dest atomically:YES]) {
                    [[NSUserDefaults standardUserDefaults] setObject:sl.soundUrl forKey:udKey];
                }
            }] resume];
        }
    }
}
-(void)tabTap:(UIButton*)b{[self navTap:b];}
-(void)openTG{
    NSURL *url = [NSURL URLWithString:@"https://t.me/zenpanels"];
    if (url) [[UIApplication sharedApplication] openURL:url options:@{} completionHandler:nil];
}
-(void)showSettingsInfo{
    [self showGameModeSelectionWithInitialTab:1];
}
-(void)buildUI{
    // ── Minimal contextual drill bar (back + title). Hidden on the three roots,
    //    which render their own large headers inside their scroll content. ──
    UIView *drill = [UIView new];
    drill.translatesAutoresizingMaskIntoConstraints = NO;
    drill.backgroundColor = UIColor.clearColor;
    [self.view addSubview:drill];
    _drillBar = drill;

    UIButton *backBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    backBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [backBtn setImage:[UIImage systemImageNamed:@"chevron.left"] forState:0];
    backBtn.tintColor = [ZENTheme silverHi];
    backBtn.contentMode = UIViewContentModeScaleAspectFit;
    [backBtn addTarget:self action:@selector(topBackTap) forControlEvents:UIControlEventTouchUpInside];
    [drill addSubview:backBtn];
    _topBackBtn = backBtn;

    UILabel *dTitle = [UILabel new];
    dTitle.translatesAutoresizingMaskIntoConstraints = NO;
    dTitle.text = @"";
    dTitle.font = [UIFont systemFontOfSize:18.5 weight:UIFontWeightBlack];
    dTitle.textColor = [ZENTheme silverHi];
    dTitle.adjustsFontSizeToFitWidth = YES; dTitle.minimumScaleFactor = 0.7;
    [drill addSubview:dTitle];
    _topTitle = dTitle;

    UILabel *dSub = [UILabel new];
    dSub.translatesAutoresizingMaskIntoConstraints = NO;
    dSub.text = @"";
    dSub.font = [UIFont monospacedSystemFontOfSize:9 weight:UIFontWeightBold];
    dSub.textColor = [ZENTheme silverMute];
    dSub.adjustsFontSizeToFitWidth = YES; dSub.minimumScaleFactor = 0.7;
    [drill addSubview:dSub];
    _topSub = dSub;

    _drillH = [drill.heightAnchor constraintEqualToConstant:0];
    _drillH.active = YES;
    drill.clipsToBounds = YES;
    drill.hidden = YES;

    // ── Functions table ──
    _tv=[[UITableView alloc]initWithFrame:CGRectZero style:UITableViewStylePlain];
    _tv.translatesAutoresizingMaskIntoConstraints=NO;
    _tv.backgroundColor=UIColor.clearColor;
    _tv.separatorStyle=UITableViewCellSeparatorStyleNone;
    _tv.dataSource=self;_tv.delegate=self;
    _tv.contentInset = UIEdgeInsetsMake(2, 0, 12, 0);
    _tv.scrollIndicatorInsets = UIEdgeInsetsMake(0, 0, 12, 0);
    UIRefreshControl *zenRC = [UIRefreshControl new];
    zenRC.tintColor = [ZENTheme silver];
    [zenRC addTarget:self action:@selector(functionsPullRefresh:) forControlEvents:UIControlEventValueChanged];
    _tv.refreshControl = zenRC;
    [self.view addSubview:_tv];

    _functionsStatusLbl = [UILabel new];
    _functionsStatusLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _functionsStatusLbl.text = @"";
    _functionsStatusLbl.font = [ZENTheme bodyFont];
    _functionsStatusLbl.textColor = [ZENTheme silverMute];
    _functionsStatusLbl.textAlignment = NSTextAlignmentCenter;
    _functionsStatusLbl.numberOfLines = 0;
    _functionsStatusLbl.hidden = YES;
    [self.view addSubview:_functionsStatusLbl];

    // ── Root screens ──
    _systemView = [self buildSystemDashboardView];
    _systemView.hidden = YES;
    [self.view addSubview:_systemView];

    _homeView = [self buildHomeView];
    _homeView.hidden = NO;
    [self.view addSubview:_homeView];

    _gameView = [self buildGameView];
    _gameView.hidden = YES;
    [self.view addSubview:_gameView];

    _accountContainer = [self buildAccountView];
    _accountContainer.hidden = YES;
    [self.view addSubview:_accountContainer];

    // ── Sub-page detail overlay (Profile / License / Device / Settings pages) ──
    _detailView = [UIView new];
    _detailView.translatesAutoresizingMaskIntoConstraints = NO;
    _detailView.backgroundColor = [ZENTheme black05];
    _detailView.hidden = YES;
    _detailView.clipsToBounds = YES;
    [self.view addSubview:_detailView];

    ZENStarfieldView *detailStars = [[ZENStarfieldView alloc] init];
    detailStars.translatesAutoresizingMaskIntoConstraints = NO;
    detailStars.userInteractionEnabled = NO;
    detailStars.brightness = 0.8;
    [_detailView addSubview:detailStars];

    _detailBack = [UIButton buttonWithType:UIButtonTypeSystem];
    _detailBack.translatesAutoresizingMaskIntoConstraints = NO;
    [_detailBack setImage:[UIImage systemImageNamed:@"chevron.left"] forState:0];
    _detailBack.tintColor = [ZENTheme silverHi];
    [_detailBack addTarget:self action:@selector(closeDetail) forControlEvents:UIControlEventTouchUpInside];
    [_detailView addSubview:_detailBack];

    _detailTitle = [UILabel new];
    _detailTitle.translatesAutoresizingMaskIntoConstraints = NO;
    _detailTitle.text = @"";
    _detailTitle.font = [UIFont systemFontOfSize:19 weight:UIFontWeightBlack];
    _detailTitle.textColor = [ZENTheme silverHi];
    [_detailView addSubview:_detailTitle];

    _detailHost = [UIView new];
    _detailHost.translatesAutoresizingMaskIntoConstraints = NO;
    _detailHost.backgroundColor = UIColor.clearColor;
    [_detailView addSubview:_detailHost];

    // ── Floating borderless glass dock: HOME / ACCOUNT / SETTINGS ──
    UIView*tabBar=[[UIView alloc]init];
    tabBar.translatesAutoresizingMaskIntoConstraints=NO;
    tabBar.backgroundColor=UIColor.clearColor;
    tabBar.layer.cornerRadius=26;
    tabBar.layer.masksToBounds = NO;
    [self.view addSubview:tabBar];
    _tabBar = tabBar;

    UIVisualEffectView *dockBlur = [[UIVisualEffectView alloc] initWithEffect:[UIBlurEffect effectWithStyle:[ZENTheme materialBlurStyle]]];
    dockBlur.translatesAutoresizingMaskIntoConstraints = NO;
    dockBlur.userInteractionEnabled = NO;
    dockBlur.layer.cornerRadius = 26;
    dockBlur.clipsToBounds = YES;
    [tabBar addSubview:dockBlur];

    UIView*tabIndicator=[[UIView alloc]initWithFrame:CGRectMake(6, 6, 60, 42)];
    tabIndicator.backgroundColor=[ZENTheme silver];
    tabIndicator.tag=999;
    tabIndicator.layer.cornerRadius=19;
    tabIndicator.layer.shadowColor=[ZENTheme silver].CGColor;
    tabIndicator.layer.shadowRadius=6;
    tabIndicator.layer.shadowOpacity=0.22;
    tabIndicator.layer.shadowOffset=CGSizeZero;
    [tabBar addSubview:tabIndicator];
    _tabIndicator = tabIndicator;

    NSMutableArray<UIButton*>*btns=[NSMutableArray array];
    NSArray*tt=@[@"HOME",@"ACCOUNT",@"SETTINGS"];
    NSArray*ic=@[@"house.fill",@"person.crop.circle.fill",@"gearshape.fill"];
    for(NSInteger i=0;i<3;i++){
        UIButton*tb=[UIButton buttonWithType:UIButtonTypeCustom];tb.translatesAutoresizingMaskIntoConstraints=NO;
        tb.tag=i;[tb addTarget:self action:@selector(navTap:) forControlEvents:UIControlEventTouchUpInside];
        tb.backgroundColor=UIColor.clearColor;

        UIImageView *ni=[UIImageView new];ni.translatesAutoresizingMaskIntoConstraints=NO;
        ni.image=[UIImage systemImageNamed:ic[i]];
        ni.contentMode=UIViewContentModeScaleAspectFit;
        ni.tintColor=[ZENTheme silverMute];
        [tb addSubview:ni];

        UILabel *nl=[UILabel new];nl.translatesAutoresizingMaskIntoConstraints=NO;
        nl.text=tt[i];
        nl.font=[UIFont systemFontOfSize:8.5 weight:UIFontWeightBold];
        nl.textColor=[ZENTheme silverMute];
        nl.textAlignment=NSTextAlignmentCenter;
        nl.adjustsFontSizeToFitWidth=YES;
        nl.minimumScaleFactor=0.7;
        [tb addSubview:nl];

        [NSLayoutConstraint activateConstraints:@[
            [ni.topAnchor constraintEqualToAnchor:tb.topAnchor constant:7],
            [ni.centerXAnchor constraintEqualToAnchor:tb.centerXAnchor],
            [ni.widthAnchor constraintEqualToConstant:19],
            [ni.heightAnchor constraintEqualToConstant:19],
            [nl.topAnchor constraintEqualToAnchor:ni.bottomAnchor constant:3],
            [nl.centerXAnchor constraintEqualToAnchor:tb.centerXAnchor],
            [nl.leadingAnchor constraintGreaterThanOrEqualToAnchor:tb.leadingAnchor constant:2],
            [nl.trailingAnchor constraintLessThanOrEqualToAnchor:tb.trailingAnchor constant:-2],
        ]];
        [btns addObject:tb];
    }
    _tabBtns=btns;

    UIStackView *tabStack = [[UIStackView alloc] initWithArrangedSubviews:btns];
    tabStack.translatesAutoresizingMaskIntoConstraints = NO;
    tabStack.axis = UILayoutConstraintAxisHorizontal;
    tabStack.distribution = UIStackViewDistributionFillEqually;
    tabStack.spacing = 2;
    tabStack.backgroundColor = UIColor.clearColor;
    [tabBar addSubview:tabStack];

    [NSLayoutConstraint activateConstraints:@[
        [drill.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor constant:6],
        [drill.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:16],
        [drill.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-16],

        [backBtn.leadingAnchor constraintEqualToAnchor:drill.leadingAnchor],
        [backBtn.centerYAnchor constraintEqualToAnchor:drill.centerYAnchor constant:-3],
        [backBtn.widthAnchor constraintEqualToConstant:30],
        [backBtn.heightAnchor constraintEqualToConstant:40],

        [dTitle.leadingAnchor constraintEqualToAnchor:backBtn.trailingAnchor constant:4],
        [dTitle.topAnchor constraintEqualToAnchor:drill.topAnchor constant:2],
        [dTitle.trailingAnchor constraintLessThanOrEqualToAnchor:drill.trailingAnchor],
        [dSub.leadingAnchor constraintEqualToAnchor:dTitle.leadingAnchor],
        [dSub.topAnchor constraintEqualToAnchor:dTitle.bottomAnchor constant:1],
        [dSub.trailingAnchor constraintLessThanOrEqualToAnchor:drill.trailingAnchor],

        [_tv.topAnchor constraintEqualToAnchor:drill.bottomAnchor constant:8],
        [_tv.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:14],
        [_tv.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-14],
        [_tv.bottomAnchor constraintEqualToAnchor:tabBar.topAnchor constant:-10],

        [_functionsStatusLbl.centerXAnchor constraintEqualToAnchor:_tv.centerXAnchor],
        [_functionsStatusLbl.centerYAnchor constraintEqualToAnchor:_tv.centerYAnchor constant:-40],
        [_functionsStatusLbl.leadingAnchor constraintGreaterThanOrEqualToAnchor:_tv.leadingAnchor constant:24],
        [_functionsStatusLbl.trailingAnchor constraintLessThanOrEqualToAnchor:_tv.trailingAnchor constant:-24],

        [_systemView.topAnchor constraintEqualToAnchor:drill.bottomAnchor constant:8],
        [_systemView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:14],
        [_systemView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-14],
        [_systemView.bottomAnchor constraintEqualToAnchor:tabBar.topAnchor constant:-10],

        [_homeView.topAnchor constraintEqualToAnchor:drill.bottomAnchor constant:8],
        [_homeView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:14],
        [_homeView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-14],
        [_homeView.bottomAnchor constraintEqualToAnchor:tabBar.topAnchor constant:-10],

        [_gameView.topAnchor constraintEqualToAnchor:drill.bottomAnchor constant:8],
        [_gameView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:14],
        [_gameView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-14],
        [_gameView.bottomAnchor constraintEqualToAnchor:tabBar.topAnchor constant:-10],

        [_accountContainer.topAnchor constraintEqualToAnchor:drill.bottomAnchor constant:8],
        [_accountContainer.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:14],
        [_accountContainer.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-14],
        [_accountContainer.bottomAnchor constraintEqualToAnchor:tabBar.topAnchor constant:-10],

        [_detailView.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor constant:6],
        [_detailView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:12],
        [_detailView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-12],
        [_detailView.bottomAnchor constraintEqualToAnchor:tabBar.topAnchor constant:-10],

        [detailStars.topAnchor constraintEqualToAnchor:_detailView.topAnchor],
        [detailStars.bottomAnchor constraintEqualToAnchor:_detailView.bottomAnchor],
        [detailStars.leadingAnchor constraintEqualToAnchor:_detailView.leadingAnchor],
        [detailStars.trailingAnchor constraintEqualToAnchor:_detailView.trailingAnchor],

        [_detailBack.leadingAnchor constraintEqualToAnchor:_detailView.leadingAnchor constant:8],
        [_detailBack.topAnchor constraintEqualToAnchor:_detailView.topAnchor constant:6],
        [_detailBack.widthAnchor constraintEqualToConstant:34],
        [_detailBack.heightAnchor constraintEqualToConstant:40],

        [_detailTitle.leadingAnchor constraintEqualToAnchor:_detailBack.trailingAnchor constant:4],
        [_detailTitle.centerYAnchor constraintEqualToAnchor:_detailBack.centerYAnchor],
        [_detailTitle.trailingAnchor constraintLessThanOrEqualToAnchor:_detailView.trailingAnchor constant:-16],

        [_detailHost.topAnchor constraintEqualToAnchor:_detailBack.bottomAnchor constant:6],
        [_detailHost.leadingAnchor constraintEqualToAnchor:_detailView.leadingAnchor],
        [_detailHost.trailingAnchor constraintEqualToAnchor:_detailView.trailingAnchor],
        [_detailHost.bottomAnchor constraintEqualToAnchor:_detailView.bottomAnchor],

        [tabBar.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:12],
        [tabBar.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-12],
        [tabBar.bottomAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor constant:-6],
        [tabBar.heightAnchor constraintEqualToConstant:64],

        [dockBlur.topAnchor constraintEqualToAnchor:tabBar.topAnchor],
        [dockBlur.bottomAnchor constraintEqualToAnchor:tabBar.bottomAnchor],
        [dockBlur.leadingAnchor constraintEqualToAnchor:tabBar.leadingAnchor],
        [dockBlur.trailingAnchor constraintEqualToAnchor:tabBar.trailingAnchor],

        [tabStack.topAnchor constraintEqualToAnchor:tabBar.topAnchor constant:6],
        [tabStack.bottomAnchor constraintEqualToAnchor:tabBar.bottomAnchor constant:-6],
        [tabStack.leadingAnchor constraintEqualToAnchor:tabBar.leadingAnchor constant:6],
        [tabStack.trailingAnchor constraintEqualToAnchor:tabBar.trailingAnchor constant:-6],
    ]];
    [self refreshModeLabels];
}

-(void)refreshModeLabels {
    BOOL isMax = [self.selectedGameMode isEqualToString:@"FFMAX"];
    _modeBadgeLbl.text = self.selectedGameMode.length ? (isMax ? @"FREE FIRE MAX" : @"FREE FIRE") : @"SELECT TARGET";
    _modeBadgeLbl.textColor=ZENRed;
    if (_cleanCacheBtn) {
        [_cleanCacheBtn setTitle:(isMax ? @"CLEAR FF MAX CACHE" : @"CLEAR FF NORMAL CACHE") forState:0];
        _cleanCacheBtn.layer.borderColor = (isMax ? [ZENRed colorWithAlphaComponent:0.75] : [ZENGreen colorWithAlphaComponent:0.65]).CGColor;
        _cacheSpin.color = isMax ? ZENRed : ZENGreen;
        _cacheStatusLbl.text = @"Ready to clean cache";
        _cacheStatusLbl.textColor = [ZENTheme silverMid];
    }
}

// ── Phase 3: Home → Game → Category → Functions ─────────────────────
-(void)typePillTap:(UITapGestureRecognizer*)g { [self goHome]; }
-(void)changeGameTap { [self goHome]; }
-(void)showHomeScreen {
    [self showScreen:ZENScreenHome animated:NO];
    // Start online catalog loading immediately so games/categories/functions
    // are ready before the user drills into them.
    [self loadGames];
}

-(NSString*)gameModeForSlug:(NSString*)slug {
    return ([slug.lowercaseString containsString:@"max"]) ? @"FFMAX" : @"FFTH";
}

#pragma mark - Games (GET /api/v2/games)

-(void)loadGames {
    NSString *urlStr = [NSString stringWithFormat:@"%@/api/v2/games?app=%@", kServerBase, ZEN_APP_ID];
    NSURL *u = [NSURL URLWithString:urlStr];
    if (!u) return;
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:u];
    [req setCachePolicy:NSURLRequestReloadIgnoringLocalAndRemoteCacheData];
    [req setValue:@"no-cache, no-store, must-revalidate" forHTTPHeaderField:@"Cache-Control"];
    req.timeoutInterval = 20.0;
    ZENSignRequest(req, ZENGetHWID());
    __weak ZENMainVC *ws = self;
    [[ZENSecureSession() dataTaskWithRequest:req completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
        NSHTTPURLResponse *hr = [r isKindOfClass:NSHTTPURLResponse.class] ? (NSHTTPURLResponse*)r : nil;
        NSArray *games = nil;
        if (d && !e && (!hr || (hr.statusCode >= 200 && hr.statusCode < 300))) {
            id j = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
            if ([j isKindOfClass:NSDictionary.class] && [((NSDictionary *)j)[@"games"] isKindOfClass:NSArray.class]) {
                games = ((NSDictionary *)j)[@"games"];
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong ZENMainVC *sv = ws; if (!sv) return;
            [sv applyGames:games];
        });
    }] resume];
}

-(void)applyGames:(NSArray*)games {
    if (!games) {
        // Network / API error: never wipe the list that is already on screen.
        if (_v2Games.count > 0) return;
        // First load offline: keep the two supported clients reachable so the app
        // never dead-ends on the Home screen.
        _v2Games = @[
            @{@"slug":@"free-fire", @"name":@"Free Fire", @"description":@"Garena Free Fire", @"icon":@""},
            @{@"slug":@"free-fire-max", @"name":@"Free Fire MAX", @"description":@"Garena Free Fire MAX", @"icon":@""}
        ];
        [self reloadGamesList];
        return;
    }
    NSMutableArray<NSDictionary*> *arr = [NSMutableArray array];
    for (id g in games) { if ([g isKindOfClass:NSDictionary.class]) [arr addObject:g]; }
    _v2Games = arr;
    [self reloadGamesList];
    [self preloadOnlineCatalog];
}

-(void)reloadGamesList {
    if (!_gamesStack) return;
    for (UIView *v in [_gamesStack.arrangedSubviews copy]) [v removeFromSuperview];
    if (_v2Games.count == 0) {
        UILabel *empty = [UILabel new];
        empty.text = @"No games available right now.";
        empty.textColor = [ZENTheme silverMute];
        empty.font = [ZENTheme bodyFont];
        empty.textAlignment = NSTextAlignmentCenter;
        [_gamesStack addArrangedSubview:empty];
        [empty.heightAnchor constraintEqualToConstant:48].active = YES;
        return;
    }
    for (NSInteger i = 0; i < (NSInteger)_v2Games.count; i++) {
        UIView *card = [self gameCardFor:_v2Games[i] index:i];
        [_gamesStack addArrangedSubview:card];
        [card.heightAnchor constraintEqualToConstant:84].active = YES;
    }
}

-(UIView*)gameCardFor:(NSDictionary*)g index:(NSInteger)idx {
    UIButton *card = [UIButton buttonWithType:UIButtonTypeCustom];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [ZENTheme black12];
    card.layer.cornerRadius = 18;
    card.layer.borderWidth = 1.1;
    card.layer.borderColor = [ZENTheme hairlineStrong].CGColor;
    card.tag = idx;
    [card addTarget:self action:@selector(gameCardTap:) forControlEvents:UIControlEventTouchUpInside];

    UIImageView *icon = [UIImageView new]; icon.translatesAutoresizingMaskIntoConstraints = NO;
    icon.contentMode = UIViewContentModeScaleAspectFit;
    icon.backgroundColor = [ZENTheme glassFillHi];
    icon.layer.cornerRadius = 14; icon.layer.masksToBounds = YES;
    icon.layer.borderWidth = 1.0; icon.layer.borderColor = [ZENTheme hairline].CGColor;
    NSString *gameIconURL = [g[@"icon"] isKindOfClass:NSString.class] ? g[@"icon"] : @"";
    ZENLoadIconIntoImageView(icon, gameIconURL, [UIImage systemImageNamed:@"gamecontroller.fill"], [ZENTheme silver]);
    [card addSubview:icon];

    NSString *name = ([g[@"name"] isKindOfClass:NSString.class] && [g[@"name"] length]) ? g[@"name"] : @"Game";
    NSString *desc = [g[@"description"] isKindOfClass:NSString.class] ? g[@"description"] : @"";

    UILabel *nl = [UILabel new]; nl.translatesAutoresizingMaskIntoConstraints = NO;
    nl.text = name;
    nl.font = [ZENTheme cardTitleFont];
    nl.textColor = [ZENTheme silverHi];
    nl.numberOfLines = 1;
    nl.adjustsFontSizeToFitWidth = YES;
    nl.minimumScaleFactor = 0.8;
    [card addSubview:nl];

    UILabel *dl = [UILabel new]; dl.translatesAutoresizingMaskIntoConstraints = NO;
    dl.text = desc;
    dl.font = [ZENTheme captionFont];
    dl.textColor = [ZENTheme silverMute];
    dl.numberOfLines = 1;
    dl.adjustsFontSizeToFitWidth = YES;
    dl.minimumScaleFactor = 0.8;
    dl.hidden = (desc.length == 0);
    [card addSubview:dl];

    UIImageView *chev = [UIImageView new]; chev.translatesAutoresizingMaskIntoConstraints = NO;
    chev.image = [UIImage systemImageNamed:@"chevron.right"];
    chev.tintColor = [ZENTheme silverMute];
    chev.contentMode = UIViewContentModeScaleAspectFit;
    [card addSubview:chev];

    [NSLayoutConstraint activateConstraints:@[
        [icon.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:14],
        [icon.centerYAnchor constraintEqualToAnchor:card.centerYAnchor],
        [icon.widthAnchor constraintEqualToConstant:48],
        [icon.heightAnchor constraintEqualToConstant:48],

        [chev.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [chev.centerYAnchor constraintEqualToAnchor:card.centerYAnchor],
        [chev.widthAnchor constraintEqualToConstant:16],
        [chev.heightAnchor constraintEqualToConstant:16],

        [nl.leadingAnchor constraintEqualToAnchor:icon.trailingAnchor constant:14],
        [nl.topAnchor constraintEqualToAnchor:card.centerYAnchor constant:-16],
        [nl.trailingAnchor constraintLessThanOrEqualToAnchor:chev.leadingAnchor constant:-10],

        [dl.leadingAnchor constraintEqualToAnchor:nl.leadingAnchor],
        [dl.topAnchor constraintEqualToAnchor:nl.bottomAnchor constant:3],
        [dl.trailingAnchor constraintLessThanOrEqualToAnchor:chev.leadingAnchor constant:-10],
    ]];
    return card;
}

-(void)gameCardTap:(UIButton*)b { [self openGameAt:b.tag]; }

-(void)openGameAt:(NSInteger)idx {
    if (idx < 0 || idx >= (NSInteger)_v2Games.count) return;
    NSDictionary *g = _v2Games[idx];
    NSString *slug = [g[@"slug"] isKindOfClass:NSString.class] ? g[@"slug"] : @"";
    _currentGameSlug = slug;
    self.selectedGameMode = [self gameModeForSlug:slug];
    [self refreshModeLabels];
    [_tv reloadData];
    [self updateGameHeader];
    [self loadCategoriesForGame:slug];
    [self showScreen:ZENScreenGame animated:YES];
}

#pragma mark - Categories (GET /api/v2/games/{slug}/categories)

-(NSArray<NSDictionary*>*)fallbackCategories {
    NSMutableArray<NSDictionary*> *a = [NSMutableArray array];
    NSString *n1 = (_cfg.opt1Name.length ? _cfg.opt1Name : @"AIMS");
    NSString *n3 = (_cfg.opt3Name.length ? _cfg.opt3Name : @"MOD SKINS");
    NSString *n4 = (_cfg.opt4Name.length ? _cfg.opt4Name : @"LOCATION");
    NSString *n5 = (_cfg.opt5Name.length ? _cfg.opt5Name : @"EXTRA");
    [a addObject:@{@"slug":@"aims", @"name":n1, @"description":@""}];
    [a addObject:@{@"slug":@"mod-skins", @"name":n3, @"description":@""}];
    [a addObject:@{@"slug":@"location", @"name":n4, @"description":@""}];
    [a addObject:@{@"slug":@"extra", @"name":n5, @"description":@""}];
    return a;
}

-(void)preloadOnlineCatalog {
    if (!_prefetchedCategories) _prefetchedCategories = [NSMutableDictionary dictionary];
    if (!_prefetchedFunctions) _prefetchedFunctions = [NSMutableDictionary dictionary];

    NSArray *games = [_v2Games copy];
    if (!games.count) return;

    __weak ZENMainVC *ws = self;
    for (NSDictionary *g in games) {
        NSString *slug = [g[@"slug"] isKindOfClass:NSString.class] ? g[@"slug"] : @"";
        if (!slug.length) continue;
        NSString *enc = [slug stringByAddingPercentEncodingWithAllowedCharacters:NSCharacterSet.URLPathAllowedCharacterSet] ?: slug;
        NSString *urlStr = [NSString stringWithFormat:@"%@/api/v2/games/%@/categories?app=%@", kServerBase, enc, ZEN_APP_ID];
        NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:urlStr]];
        req.cachePolicy = NSURLRequestReloadIgnoringLocalAndRemoteCacheData;
        [req setValue:@"no-cache, no-store, must-revalidate" forHTTPHeaderField:@"Cache-Control"];
        ZENSignRequest(req, ZENGetHWID());
        [[ZENSecureSession() dataTaskWithRequest:req completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
            NSHTTPURLResponse *hr = [r isKindOfClass:NSHTTPURLResponse.class] ? (NSHTTPURLResponse *)r : nil;
            id j = (d && !e && (!hr || (hr.statusCode >= 200 && hr.statusCode < 300))) ? [NSJSONSerialization JSONObjectWithData:d options:0 error:nil] : nil;
            NSArray *cats = [j isKindOfClass:NSDictionary.class] && [j[@"categories"] isKindOfClass:NSArray.class] ? j[@"categories"] : nil;
            if (!cats) return;
            dispatch_async(dispatch_get_main_queue(), ^{
                __strong ZENMainVC *sv = ws; if (!sv) return;
                sv->_prefetchedCategories[slug] = cats;
                if ([sv->_currentGameSlug isEqualToString:slug]) {
                    [sv applyCategories:cats];
                }
                for (NSDictionary *cat in cats) {
                    NSString *cid = [cat[@"id"] isKindOfClass:NSString.class] ? cat[@"id"] : @"";
                    if (!cid.length) continue;
                    NSString *fURL = [NSString stringWithFormat:@"%@/api/v2/categories/%@/functions",
                                      kServerBase, [cid stringByAddingPercentEncodingWithAllowedCharacters:NSCharacterSet.URLPathAllowedCharacterSet] ?: cid];
                    NSMutableURLRequest *fr = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:fURL]];
                    fr.cachePolicy = NSURLRequestReloadIgnoringLocalAndRemoteCacheData;
                    [fr setValue:@"no-cache, no-store, must-revalidate" forHTTPHeaderField:@"Cache-Control"];
                    ZENSignRequest(fr, ZENGetHWID());
                    [[ZENSecureSession() dataTaskWithRequest:fr completionHandler:^(NSData *fd, NSURLResponse *fresp, NSError *fe) {
                        NSHTTPURLResponse *fhr = [fresp isKindOfClass:NSHTTPURLResponse.class] ? (NSHTTPURLResponse *)fresp : nil;
                        id fj = (fd && !fe && (!fhr || (fhr.statusCode >= 200 && fhr.statusCode < 300))) ? [NSJSONSerialization JSONObjectWithData:fd options:0 error:nil] : nil;
                        NSArray *funcs = [fj isKindOfClass:NSDictionary.class] && [fj[@"functions"] isKindOfClass:NSArray.class] ? fj[@"functions"] : nil;
                        if (!funcs) return;
                        dispatch_async(dispatch_get_main_queue(), ^{
                            __strong ZENMainVC *sv2 = ws; if (!sv2) return;
                            sv2->_prefetchedFunctions[cid] = funcs;
                        });
                    }] resume];
                }
            });
        }] resume];
    }
}

-(void)loadCategoriesForGame:(NSString*)slug {
    [self loadCategoriesForGame:slug silent:NO];
}

-(void)loadCategoriesForGame:(NSString*)slug silent:(BOOL)silent {
    if (!slug.length) {
        _categoriesLoading = NO;
        if (!silent || _v2Categories.count == 0) {
            _v2Categories = [self fallbackCategories];
            [self reloadCategoriesList];
        }
        return;
    }
    if (!silent) {
        _categoriesLoading = YES;
        NSArray *prefetched = _prefetchedCategories[slug];
        if (prefetched.count) {
            [self applyCategories:prefetched];
        } else {
            _v2Categories = @[];
            [self reloadCategoriesList];
        }
    }

    NSString *enc = [slug stringByAddingPercentEncodingWithAllowedCharacters:[NSCharacterSet URLPathAllowedCharacterSet]] ?: slug;
    NSString *urlStr = [NSString stringWithFormat:@"%@/api/v2/games/%@/categories?app=%@", kServerBase, enc, ZEN_APP_ID];
    NSURL *u = [NSURL URLWithString:urlStr];
    if (!u) {
        _categoriesLoading = NO;
        if (!silent || _v2Categories.count == 0) {
            _v2Categories = [self fallbackCategories];
            [self reloadCategoriesList];
        }
        return;
    }

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:u];
    [req setCachePolicy:NSURLRequestReloadIgnoringLocalAndRemoteCacheData];
    [req setValue:@"no-cache, no-store, must-revalidate" forHTTPHeaderField:@"Cache-Control"];
    req.timeoutInterval = 20.0;
    ZENSignRequest(req, ZENGetHWID());
    __weak ZENMainVC *ws = self;
    NSString *wantSlug = slug;
    [[ZENSecureSession() dataTaskWithRequest:req completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
        NSHTTPURLResponse *hr = [r isKindOfClass:NSHTTPURLResponse.class] ? (NSHTTPURLResponse*)r : nil;
        NSArray *cats = nil;
        if (d && !e && (!hr || (hr.statusCode >= 200 && hr.statusCode < 300))) {
            id j = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
            if ([j isKindOfClass:NSDictionary.class] && [((NSDictionary *)j)[@"categories"] isKindOfClass:NSArray.class]) {
                cats = ((NSDictionary *)j)[@"categories"];
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong ZENMainVC *sv = ws; if (!sv) return;
            // Ignore a stale response if the user already moved to another game.
            NSString *cur = [sv currentGameSlug];
            if (cur.length && ![cur isEqualToString:wantSlug]) return;
            sv->_categoriesLoading = NO;
            if (!cats) {
                // Transient failure: keep the categories already on screen.
                if (sv->_v2Categories.count == 0) [sv applyCategories:nil];
                return;
            }
            [sv applyCategories:cats];
        });
    }] resume];
}

-(NSString*)currentGameSlug { return _currentGameSlug; }

-(void)applyCategories:(NSArray*)cats {
    _categoriesLoading = NO;
    if (!cats) {
        // Network / API failure on first load: use fallback categories so the app
        // stays usable offline. A successful empty response is respected below.
        _v2Categories = [self fallbackCategories];
        [self reloadCategoriesList];
        return;
    }
    NSMutableArray<NSDictionary*> *arr = [NSMutableArray array];
    for (id c in cats) { if ([c isKindOfClass:NSDictionary.class]) [arr addObject:c]; }
    _v2Categories = arr;
    [self reloadCategoriesList];
    if (_screen == ZENScreenGame) [self updateGameHeader];
    if (_screen == ZENScreenFunctions && _selectedCategory) {
        // Keep the selected category metadata fresh (name/path/icon) after refresh.
        NSString *selId = [_selectedCategory[@"id"] isKindOfClass:NSString.class] ? _selectedCategory[@"id"] : @"";
        for (NSDictionary *c in _v2Categories) {
            NSString *cid = [c[@"id"] isKindOfClass:NSString.class] ? c[@"id"] : @"";
            if (selId.length && [cid isEqualToString:selId]) {
                _selectedCategory = c;
                [self fetchFunctionsForCategory:c silent:YES];
                break;
            }
        }
    }
}

-(void)reloadCategoriesList {
    if (!_catStack) return;
    for (UIView *v in [_catStack.arrangedSubviews copy]) [v removeFromSuperview];
    if (_v2Categories.count == 0) {
        UILabel *empty = [UILabel new];
        empty.text = _categoriesLoading ? @"Loading categories..." : @"No categories available right now.";
        empty.textColor = [ZENTheme silverMute];
        empty.font = [ZENTheme bodyFont];
        empty.textAlignment = NSTextAlignmentCenter;
        [_catStack addArrangedSubview:empty];
        [empty.heightAnchor constraintEqualToConstant:48].active = YES;
        return;
    }
    for (NSInteger i = 0; i < (NSInteger)_v2Categories.count; i++) {
        UIView *card = [self categoryCardFor:_v2Categories[i] index:i];
        [_catStack addArrangedSubview:card];
        [card.heightAnchor constraintEqualToConstant:76].active = YES;
    }
}

-(NSString*)iconForCategorySlug:(NSString*)slug {
    NSString *s = slug.lowercaseString;
    if ([s containsString:@"aim"]) return @"scope";
    if ([s containsString:@"location"] || [s containsString:@"map"]) return @"location.fill";
    if ([s containsString:@"skin"] || [s containsString:@"mod"]) return @"tshirt.fill";
    if ([s containsString:@"extra"] || [s containsString:@"misc"]) return @"plus.square.fill";
    return @"square.grid.2x2.fill";
}

-(UIView*)categoryCardFor:(NSDictionary*)c index:(NSInteger)idx {
    NSString *slug = [c[@"slug"] isKindOfClass:NSString.class] ? c[@"slug"] : @"";
    NSInteger tab = [self tabForCategorySlug:slug];
    BOOL locked = [self isCategoryLocked:tab];

    NSString *name = ([c[@"name"] isKindOfClass:NSString.class] && [c[@"name"] length]) ? c[@"name"] : slug.uppercaseString;
    NSString *desc = [c[@"description"] isKindOfClass:NSString.class] ? c[@"description"] : @"";

    UIButton *card = [UIButton buttonWithType:UIButtonTypeCustom];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [ZENTheme black12];
    card.layer.cornerRadius = 18;
    card.layer.borderWidth = 1.1;
    card.layer.borderColor = locked ? [[ZENTheme danger] colorWithAlphaComponent:0.45].CGColor : [ZENTheme hairlineStrong].CGColor;
    card.tag = idx;
    card.alpha = locked ? 0.6 : 1.0;
    [card addTarget:self action:@selector(categoryCardTap:) forControlEvents:UIControlEventTouchUpInside];

    UIImageView *icon = [UIImageView new]; icon.translatesAutoresizingMaskIntoConstraints = NO;
    icon.contentMode = UIViewContentModeScaleAspectFit;
    icon.backgroundColor = [ZENTheme glassFillHi];
    icon.layer.cornerRadius = 13; icon.layer.masksToBounds = YES;
    icon.layer.borderWidth = 1.0; icon.layer.borderColor = [ZENTheme hairline].CGColor;
    NSString *catIconURL = [c[@"icon"] isKindOfClass:NSString.class] ? c[@"icon"] : @"";
    ZENLoadIconIntoImageView(icon, catIconURL, [UIImage systemImageNamed:[self iconForCategorySlug:slug]], locked ? [ZENTheme danger] : [ZENTheme silver]);
    [card addSubview:icon];

    UILabel *nl = [UILabel new]; nl.translatesAutoresizingMaskIntoConstraints = NO;
    nl.text = name;
    nl.font = [ZENTheme cardTitleFont];
    nl.textColor = [ZENTheme silverHi];
    nl.numberOfLines = 1;
    nl.adjustsFontSizeToFitWidth = YES;
    nl.minimumScaleFactor = 0.8;
    [card addSubview:nl];

    UILabel *dl = [UILabel new]; dl.translatesAutoresizingMaskIntoConstraints = NO;
    dl.text = desc.length ? desc : (locked ? @"Locked for your license tier" : @"Browse online functions");
    dl.font = [ZENTheme captionFont];
    dl.textColor = locked ? [ZENTheme danger] : [ZENTheme silverMute];
    dl.numberOfLines = 1;
    dl.adjustsFontSizeToFitWidth = YES;
    dl.minimumScaleFactor = 0.8;
    [card addSubview:dl];

    UIImageView *trail = [UIImageView new]; trail.translatesAutoresizingMaskIntoConstraints = NO;
    trail.image = [UIImage systemImageNamed:(locked ? @"lock.fill" : @"chevron.right")];
    trail.tintColor = locked ? [ZENTheme danger] : [ZENTheme silverMute];
    trail.contentMode = UIViewContentModeScaleAspectFit;
    [card addSubview:trail];

    [NSLayoutConstraint activateConstraints:@[
        [icon.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:14],
        [icon.centerYAnchor constraintEqualToAnchor:card.centerYAnchor],
        [icon.widthAnchor constraintEqualToConstant:52],
        [icon.heightAnchor constraintEqualToConstant:52],

        [trail.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [trail.centerYAnchor constraintEqualToAnchor:card.centerYAnchor],
        [trail.widthAnchor constraintEqualToConstant:16],
        [trail.heightAnchor constraintEqualToConstant:16],

        [nl.leadingAnchor constraintEqualToAnchor:icon.trailingAnchor constant:13],
        [nl.topAnchor constraintEqualToAnchor:card.centerYAnchor constant:-15],
        [nl.trailingAnchor constraintLessThanOrEqualToAnchor:trail.leadingAnchor constant:-10],

        [dl.leadingAnchor constraintEqualToAnchor:nl.leadingAnchor],
        [dl.topAnchor constraintEqualToAnchor:nl.bottomAnchor constant:3],
        [dl.trailingAnchor constraintLessThanOrEqualToAnchor:trail.leadingAnchor constant:-10],
    ]];
    return card;
}

-(void)categoryCardTap:(UIButton*)b { [self openCategoryAt:b.tag]; }

-(void)openCategoryAt:(NSInteger)idx {
    if (idx < 0 || idx >= (NSInteger)_v2Categories.count) return;
    NSDictionary *c = _v2Categories[idx];
    NSString *slug = [c[@"slug"] isKindOfClass:NSString.class] ? c[@"slug"] : @"";
    NSInteger tab = [self tabForCategorySlug:slug];
    if ([self isCategoryLocked:tab]) { [self showPopup:@"CATEGORY LOCKED"]; return; }
    [self selectCategoryTab:tab];
    _selectedCategory = c;
    [self showScreen:ZENScreenFunctions animated:YES];
    [self fetchFunctionsForCategory:c silent:NO];
}

-(void)updateGameHeader {
    NSDictionary *g = [self currentGameDict];
    NSString *name = ([g[@"name"] isKindOfClass:NSString.class] && [g[@"name"] length]) ? g[@"name"] : @"SELECT GAME";
    NSString *desc = [g[@"description"] isKindOfClass:NSString.class] ? g[@"description"] : @"";
    if (_gameNameLbl) _gameNameLbl.text = name;
    if (_gameDescLbl) _gameDescLbl.text = desc.length ? desc : @"Choose a category to browse its functions";
    if (_gameHeaderIcon) {
        NSString *iconURL = [g[@"icon"] isKindOfClass:NSString.class] ? g[@"icon"] : @"";
        ZENLoadIconIntoImageView(_gameHeaderIcon, iconURL, [UIImage systemImageNamed:@"gamecontroller.fill"], [ZENTheme silver]);
    }
    BOOL isMax = [self.selectedGameMode isEqualToString:@"FFMAX"];
    if (_gameModeLbl) {
        _gameModeLbl.text = self.selectedGameMode.length ? (isMax ? @"FF MAX" : @"FF NORMAL") : @"NOT SELECTED";
        _gameModeLbl.textColor = self.selectedGameMode.length ? [ZENTheme success] : [ZENTheme silverMute];
    }
}

#pragma mark - Home screen

-(UIView*)buildHomeView {
    UIScrollView *sv = [UIScrollView new];
    sv.translatesAutoresizingMaskIntoConstraints = NO;
    sv.showsVerticalScrollIndicator = NO;
    sv.alwaysBounceVertical = YES;

    UIView *content = [UIView new];
    content.translatesAutoresizingMaskIntoConstraints = NO;
    [sv addSubview:content];

    NSString *tierRaw = [[NSUserDefaults standardUserDefaults] stringForKey:kKeyTier] ?: @"premium";
    NSString *tierUp = tierRaw.uppercaseString;
    NSString *hwid = ZENGetHWID();
    NSString *hwShort = hwid.length > 16 ? [[hwid substringToIndex:16] uppercaseString] : hwid.uppercaseString;
    NSString *pName = [self zenProfileName];

    // ── Premium eyebrow ──
    UIView *eyebrow = [UIView new];
    eyebrow.translatesAutoresizingMaskIntoConstraints = NO;
    eyebrow.backgroundColor = [ZENTheme glassFillHi];
    eyebrow.layer.cornerRadius = 11;
    eyebrow.layer.borderWidth = 0.9;
    eyebrow.layer.borderColor = [ZENTheme hairlineStrong].CGColor;
    [content addSubview:eyebrow];

    UIImageView *crown = [UIImageView new];
    crown.translatesAutoresizingMaskIntoConstraints = NO;
    crown.image = [UIImage systemImageNamed:@"crown.fill"];
    crown.tintColor = [ZENTheme silver];
    crown.contentMode = UIViewContentModeScaleAspectFit;
    [eyebrow addSubview:crown];

    UILabel *eyeLbl = [UILabel new];
    eyeLbl.translatesAutoresizingMaskIntoConstraints = NO;
    eyeLbl.text = [NSString stringWithFormat:@"%@ MEMBER", tierUp];
    eyeLbl.font = [UIFont monospacedSystemFontOfSize:9.5 weight:UIFontWeightBold];
    eyeLbl.textColor = [ZENTheme silverHi];
    [eyebrow addSubview:eyeLbl];

    // ── Welcome ──
    UILabel *welcome = [UILabel new];
    welcome.translatesAutoresizingMaskIntoConstraints = NO;
    welcome.text = @"Welcome Back";
    welcome.font = [UIFont systemFontOfSize:30 weight:UIFontWeightHeavy];
    welcome.textColor = [ZENTheme silverHi];
    welcome.adjustsFontSizeToFitWidth = YES;
    welcome.minimumScaleFactor = 0.7;
    [content addSubview:welcome];

    UILabel *welcomeSub = [UILabel new];
    welcomeSub.translatesAutoresizingMaskIntoConstraints = NO;
    welcomeSub.text = [NSString stringWithFormat:@"%@ · Select your game to continue", pName];
    welcomeSub.font = [ZENTheme bodyFont];
    welcomeSub.textColor = [ZENTheme silverMid];
    welcomeSub.adjustsFontSizeToFitWidth = YES;
    welcomeSub.minimumScaleFactor = 0.75;
    [content addSubview:welcomeSub];

    // ── Device ID card ──
    UIButton *devCard = [UIButton buttonWithType:UIButtonTypeCustom];
    devCard.translatesAutoresizingMaskIntoConstraints = NO;
    devCard.backgroundColor = [ZENTheme black12];
    devCard.layer.cornerRadius = 18;
    devCard.layer.borderWidth = 1.0;
    devCard.layer.borderColor = [ZENTheme hairline].CGColor;
    [devCard addTarget:self action:@selector(copyDeviceIDTap) forControlEvents:UIControlEventTouchUpInside];
    [content addSubview:devCard];

    UIImageView *devIcon = [UIImageView new];
    devIcon.translatesAutoresizingMaskIntoConstraints = NO;
    devIcon.image = [UIImage systemImageNamed:@"cpu.fill"];
    devIcon.tintColor = [ZENTheme silver];
    devIcon.contentMode = UIViewContentModeScaleAspectFit;
    devIcon.backgroundColor = [ZENTheme glassFillHi];
    devIcon.layer.cornerRadius = 12;
    [devCard addSubview:devIcon];

    UILabel *devCap = [UILabel new];
    devCap.translatesAutoresizingMaskIntoConstraints = NO;
    devCap.text = @"DEVICE ID";
    devCap.font = [UIFont monospacedSystemFontOfSize:9 weight:UIFontWeightBold];
    devCap.textColor = [ZENTheme silverMute];
    [devCard addSubview:devCap];

    UILabel *devVal = [UILabel new];
    devVal.translatesAutoresizingMaskIntoConstraints = NO;
    devVal.text = [NSString stringWithFormat:@"%@…", hwShort];
    devVal.font = [UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightBold];
    devVal.textColor = [ZENTheme silverHi];
    devVal.adjustsFontSizeToFitWidth = YES;
    devVal.minimumScaleFactor = 0.7;
    [devCard addSubview:devVal];

    UIImageView *copyIc = [UIImageView new];
    copyIc.translatesAutoresizingMaskIntoConstraints = NO;
    copyIc.image = [UIImage systemImageNamed:@"doc.on.doc"];
    copyIc.tintColor = [ZENTheme silverMute];
    copyIc.contentMode = UIViewContentModeScaleAspectFit;
    [devCard addSubview:copyIc];

    // ── Select App & Game ──
    UILabel *sec1 = [UILabel new];
    sec1.translatesAutoresizingMaskIntoConstraints = NO;
    sec1.text = @"SELECT APP & GAME";
    sec1.font = [ZENTheme sectionFont];
    sec1.textColor = [ZENTheme silverHi];
    [content addSubview:sec1];

    UILabel *sec1sub = [UILabel new];
    sec1sub.translatesAutoresizingMaskIntoConstraints = NO;
    sec1sub.text = @"Choose the client installed on this device";
    sec1sub.font = [ZENTheme captionFont];
    sec1sub.textColor = [ZENTheme silverMute];
    [content addSubview:sec1sub];

    UILabel *gamesLbl = [UILabel new];
    gamesLbl.translatesAutoresizingMaskIntoConstraints = NO;
    gamesLbl.text = @"AVAILABLE GAMES";
    gamesLbl.font = [UIFont monospacedSystemFontOfSize:9.5 weight:UIFontWeightBold];
    gamesLbl.textColor = [ZENTheme silverMute];
    [content addSubview:gamesLbl];

    UIStackView *stack = [UIStackView new];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 12;
    stack.alignment = UIStackViewAlignmentFill;
    [content addSubview:stack];
    _gamesStack = stack;

    UILabel *loading = [UILabel new];
    loading.text = @"Loading games…";
    loading.textColor = [ZENTheme silverMute];
    loading.font = [ZENTheme bodyFont];
    loading.textAlignment = NSTextAlignmentCenter;
    [stack addArrangedSubview:loading];
    [loading.heightAnchor constraintEqualToConstant:48].active = YES;

    [NSLayoutConstraint activateConstraints:@[
        [content.topAnchor constraintEqualToAnchor:sv.topAnchor],
        [content.bottomAnchor constraintEqualToAnchor:sv.bottomAnchor],
        [content.leadingAnchor constraintEqualToAnchor:sv.leadingAnchor],
        [content.trailingAnchor constraintEqualToAnchor:sv.trailingAnchor],
        [content.widthAnchor constraintEqualToAnchor:sv.widthAnchor],

        [eyebrow.topAnchor constraintEqualToAnchor:content.topAnchor constant:12],
        [eyebrow.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:2],
        [eyebrow.heightAnchor constraintEqualToConstant:22],
        [crown.leadingAnchor constraintEqualToAnchor:eyebrow.leadingAnchor constant:9],
        [crown.centerYAnchor constraintEqualToAnchor:eyebrow.centerYAnchor],
        [crown.widthAnchor constraintEqualToConstant:12],
        [crown.heightAnchor constraintEqualToConstant:12],
        [eyeLbl.leadingAnchor constraintEqualToAnchor:crown.trailingAnchor constant:6],
        [eyeLbl.trailingAnchor constraintEqualToAnchor:eyebrow.trailingAnchor constant:-10],
        [eyeLbl.centerYAnchor constraintEqualToAnchor:eyebrow.centerYAnchor],

        [welcome.topAnchor constraintEqualToAnchor:eyebrow.bottomAnchor constant:12],
        [welcome.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:2],
        [welcome.trailingAnchor constraintLessThanOrEqualToAnchor:content.trailingAnchor],

        [welcomeSub.topAnchor constraintEqualToAnchor:welcome.bottomAnchor constant:4],
        [welcomeSub.leadingAnchor constraintEqualToAnchor:welcome.leadingAnchor],
        [welcomeSub.trailingAnchor constraintLessThanOrEqualToAnchor:content.trailingAnchor],

        [devCard.topAnchor constraintEqualToAnchor:welcomeSub.bottomAnchor constant:16],
        [devCard.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [devCard.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        [devCard.heightAnchor constraintEqualToConstant:64],

        [devIcon.leadingAnchor constraintEqualToAnchor:devCard.leadingAnchor constant:14],
        [devIcon.centerYAnchor constraintEqualToAnchor:devCard.centerYAnchor],
        [devIcon.widthAnchor constraintEqualToConstant:38],
        [devIcon.heightAnchor constraintEqualToConstant:38],

        [devCap.leadingAnchor constraintEqualToAnchor:devIcon.trailingAnchor constant:12],
        [devCap.topAnchor constraintEqualToAnchor:devCard.topAnchor constant:13],
        [devVal.leadingAnchor constraintEqualToAnchor:devCap.leadingAnchor],
        [devVal.topAnchor constraintEqualToAnchor:devCap.bottomAnchor constant:3],
        [devVal.trailingAnchor constraintLessThanOrEqualToAnchor:copyIc.leadingAnchor constant:-8],

        [copyIc.trailingAnchor constraintEqualToAnchor:devCard.trailingAnchor constant:-16],
        [copyIc.centerYAnchor constraintEqualToAnchor:devCard.centerYAnchor],
        [copyIc.widthAnchor constraintEqualToConstant:17],
        [copyIc.heightAnchor constraintEqualToConstant:17],

        [sec1.topAnchor constraintEqualToAnchor:devCard.bottomAnchor constant:22],
        [sec1.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:2],
        [sec1.trailingAnchor constraintLessThanOrEqualToAnchor:content.trailingAnchor],
        [sec1sub.topAnchor constraintEqualToAnchor:sec1.bottomAnchor constant:4],
        [sec1sub.leadingAnchor constraintEqualToAnchor:sec1.leadingAnchor],
        [sec1sub.trailingAnchor constraintLessThanOrEqualToAnchor:content.trailingAnchor],

        [gamesLbl.topAnchor constraintEqualToAnchor:sec1sub.bottomAnchor constant:16],
        [gamesLbl.leadingAnchor constraintEqualToAnchor:sec1.leadingAnchor],

        [stack.topAnchor constraintEqualToAnchor:gamesLbl.bottomAnchor constant:9],
        [stack.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [stack.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        [stack.bottomAnchor constraintEqualToAnchor:content.bottomAnchor constant:-16],
    ]];

    return sv;
}

-(UIView*)buildGameView {
    UIScrollView *sv = [UIScrollView new];
    sv.translatesAutoresizingMaskIntoConstraints = NO;
    sv.showsVerticalScrollIndicator = NO;
    sv.alwaysBounceVertical = YES;

    UIView *content = [UIView new];
    content.translatesAutoresizingMaskIntoConstraints = NO;
    [sv addSubview:content];

    UIView *hdr = [UIView new]; hdr.translatesAutoresizingMaskIntoConstraints = NO;
    hdr.backgroundColor = [ZENTheme black00];
    hdr.layer.cornerRadius = 22;
    hdr.layer.borderWidth = 0.8;
    hdr.layer.borderColor = [ZENTheme hairlineStrong].CGColor;
    hdr.layer.shadowColor = [ZENTheme silver].CGColor;
    hdr.layer.shadowRadius = 16; hdr.layer.shadowOpacity = 0.20; hdr.layer.shadowOffset = CGSizeZero;
    [content addSubview:hdr];

    UIImageView *gIcon = [UIImageView new]; gIcon.translatesAutoresizingMaskIntoConstraints = NO;
    gIcon.image = [UIImage systemImageNamed:@"gamecontroller.fill"];
    gIcon.tintColor = [ZENTheme silver];
    gIcon.contentMode = UIViewContentModeScaleAspectFit;
    gIcon.backgroundColor = [ZENTheme glassFillHi];
    gIcon.layer.cornerRadius = 20; gIcon.layer.masksToBounds = YES;
    gIcon.layer.borderWidth = 1.0; gIcon.layer.borderColor = [ZENTheme hairline].CGColor;
    [hdr addSubview:gIcon];

    _gameHeaderIcon = gIcon;

    _gameNameLbl = [UILabel new]; _gameNameLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _gameNameLbl.text = @"SELECT GAME";
    _gameNameLbl.font = [UIFont systemFontOfSize:19 weight:UIFontWeightBlack];
    _gameNameLbl.textColor = [ZENTheme silverHi];
    _gameNameLbl.adjustsFontSizeToFitWidth = YES; _gameNameLbl.minimumScaleFactor = 0.75;
    [hdr addSubview:_gameNameLbl];

    _gameDescLbl = [UILabel new]; _gameDescLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _gameDescLbl.text = @"Choose a category to browse its functions";
    _gameDescLbl.font = [ZENTheme captionFont];
    _gameDescLbl.textColor = [ZENTheme silverMute];
    _gameDescLbl.adjustsFontSizeToFitWidth = YES; _gameDescLbl.minimumScaleFactor = 0.8;
    [hdr addSubview:_gameDescLbl];

    _gameModeLbl = [UILabel new]; _gameModeLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _gameModeLbl.text = @"NOT SELECTED";
    _gameModeLbl.font = [UIFont monospacedSystemFontOfSize:9 weight:UIFontWeightBold];
    _gameModeLbl.textColor = [ZENTheme silverMute];
    _gameModeLbl.backgroundColor = [ZENTheme glassFillHi];
    _gameModeLbl.layer.cornerRadius = 10; _gameModeLbl.layer.masksToBounds = YES;
    _gameModeLbl.textAlignment = NSTextAlignmentCenter;
    [hdr addSubview:_gameModeLbl];

    UIButton *changeBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    changeBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [changeBtn setTitle:@"CHANGE" forState:0];
    [changeBtn setTitleColor:[ZENTheme silverHi] forState:0];
    changeBtn.titleLabel.font = [UIFont monospacedSystemFontOfSize:9.5 weight:UIFontWeightBold];
    changeBtn.backgroundColor = [ZENTheme glassFillHi];
    changeBtn.layer.cornerRadius = 11;
    changeBtn.layer.borderWidth = 1.0;
    changeBtn.layer.borderColor = [ZENTheme hairlineStrong].CGColor;
    changeBtn.contentEdgeInsets = UIEdgeInsetsMake(6, 12, 6, 12);
    [changeBtn addTarget:self action:@selector(changeGameTap) forControlEvents:UIControlEventTouchUpInside];
    [hdr addSubview:changeBtn];

    UILabel *sec = [UILabel new]; sec.translatesAutoresizingMaskIntoConstraints = NO;
    sec.text = @"CATEGORIES";
    sec.font = [ZENTheme sectionFont];
    sec.textColor = [ZENTheme silverHi];
    [content addSubview:sec];

    UILabel *secSub = [UILabel new]; secSub.translatesAutoresizingMaskIntoConstraints = NO;
    secSub.text = @"Select a category to see its online functions";
    secSub.font = [ZENTheme captionFont];
    secSub.textColor = [ZENTheme silverMute];
    [content addSubview:secSub];

    UIStackView *catStack = [UIStackView new];
    catStack.translatesAutoresizingMaskIntoConstraints = NO;
    catStack.axis = UILayoutConstraintAxisVertical;
    catStack.spacing = 12;
    catStack.alignment = UIStackViewAlignmentFill;
    [content addSubview:catStack];
    _catStack = catStack;

    UILabel *catLoading = [UILabel new];
    catLoading.text = @"Loading categories…";
    catLoading.textColor = [ZENTheme silverMute];
    catLoading.font = [ZENTheme bodyFont];
    catLoading.textAlignment = NSTextAlignmentCenter;
    [catStack addArrangedSubview:catLoading];
    [catLoading.heightAnchor constraintEqualToConstant:48].active = YES;

    [NSLayoutConstraint activateConstraints:@[
        [content.topAnchor constraintEqualToAnchor:sv.topAnchor],
        [content.bottomAnchor constraintEqualToAnchor:sv.bottomAnchor],
        [content.leadingAnchor constraintEqualToAnchor:sv.leadingAnchor],
        [content.trailingAnchor constraintEqualToAnchor:sv.trailingAnchor],
        [content.widthAnchor constraintEqualToAnchor:sv.widthAnchor],

        [hdr.topAnchor constraintEqualToAnchor:content.topAnchor constant:6],
        [hdr.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [hdr.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        [hdr.heightAnchor constraintEqualToConstant:96],

        [gIcon.leadingAnchor constraintEqualToAnchor:hdr.leadingAnchor constant:16],
        [gIcon.topAnchor constraintEqualToAnchor:hdr.topAnchor constant:20],
        [gIcon.widthAnchor constraintEqualToConstant:44],
        [gIcon.heightAnchor constraintEqualToConstant:44],

        [_gameNameLbl.leadingAnchor constraintEqualToAnchor:gIcon.trailingAnchor constant:14],
        [_gameNameLbl.topAnchor constraintEqualToAnchor:hdr.topAnchor constant:18],
        [_gameNameLbl.trailingAnchor constraintLessThanOrEqualToAnchor:changeBtn.leadingAnchor constant:-10],

        [_gameDescLbl.leadingAnchor constraintEqualToAnchor:_gameNameLbl.leadingAnchor],
        [_gameDescLbl.topAnchor constraintEqualToAnchor:_gameNameLbl.bottomAnchor constant:4],
        [_gameDescLbl.trailingAnchor constraintLessThanOrEqualToAnchor:hdr.trailingAnchor constant:-16],

        [changeBtn.trailingAnchor constraintEqualToAnchor:hdr.trailingAnchor constant:-14],
        [changeBtn.topAnchor constraintEqualToAnchor:hdr.topAnchor constant:16],
        [changeBtn.heightAnchor constraintEqualToConstant:26],

        [_gameModeLbl.leadingAnchor constraintEqualToAnchor:gIcon.trailingAnchor constant:14],
        [_gameModeLbl.bottomAnchor constraintEqualToAnchor:hdr.bottomAnchor constant:-18],
        [_gameModeLbl.widthAnchor constraintGreaterThanOrEqualToConstant:84],
        [_gameModeLbl.heightAnchor constraintEqualToConstant:20],

        [sec.topAnchor constraintEqualToAnchor:hdr.bottomAnchor constant:20],
        [sec.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:2],
        [sec.trailingAnchor constraintLessThanOrEqualToAnchor:content.trailingAnchor],

        [secSub.topAnchor constraintEqualToAnchor:sec.bottomAnchor constant:4],
        [secSub.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:2],
        [secSub.trailingAnchor constraintLessThanOrEqualToAnchor:content.trailingAnchor],

        [catStack.topAnchor constraintEqualToAnchor:secSub.bottomAnchor constant:10],
        [catStack.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [catStack.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        [catStack.bottomAnchor constraintEqualToAnchor:content.bottomAnchor constant:-14],
    ]];

    return sv;
}

#pragma mark - Settings helpers

-(UIView*)zenVSpacer:(CGFloat)height {
    UIView *sp = [UIView new];
    sp.translatesAutoresizingMaskIntoConstraints = NO;
    sp.userInteractionEnabled = NO;
    [sp.heightAnchor constraintEqualToConstant:height].active = YES;
    return sp;
}

-(UIView*)zenGroupedCardWithRows:(NSArray<UIView*>*)rows {
    UIView *card = [UIView new];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [ZENTheme black12];
    card.layer.cornerRadius = 18;
    card.layer.borderWidth = 1.1;
    card.layer.borderColor = [ZENTheme hairlineStrong].CGColor;
    card.clipsToBounds = YES;

    UIStackView *st = [UIStackView new];
    st.translatesAutoresizingMaskIntoConstraints = NO;
    st.axis = UILayoutConstraintAxisVertical;
    st.spacing = 0;
    st.alignment = UIStackViewAlignmentFill;
    [card addSubview:st];
    [NSLayoutConstraint activateConstraints:@[
        [st.topAnchor constraintEqualToAnchor:card.topAnchor constant:5],
        [st.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-5],
        [st.leadingAnchor constraintEqualToAnchor:card.leadingAnchor],
        [st.trailingAnchor constraintEqualToAnchor:card.trailingAnchor],
    ]];

    for (NSUInteger i = 0; i < rows.count; i++) {
        UIView *r = rows[i];
        [st addArrangedSubview:r];
        if (i + 1 < rows.count) {
            UIView *wrap = [UIView new];
            wrap.translatesAutoresizingMaskIntoConstraints = NO;
            UIView *div = [UIView new];
            div.translatesAutoresizingMaskIntoConstraints = NO;
            div.backgroundColor = [ZENTheme hairlineSoft];
            [wrap addSubview:div];
            [NSLayoutConstraint activateConstraints:@[
                [div.leadingAnchor constraintEqualToAnchor:wrap.leadingAnchor constant:47],
                [div.trailingAnchor constraintEqualToAnchor:wrap.trailingAnchor],
                [div.topAnchor constraintEqualToAnchor:wrap.topAnchor],
                [div.bottomAnchor constraintEqualToAnchor:wrap.bottomAnchor],
                [wrap.heightAnchor constraintEqualToConstant:0.5],
            ]];
            [st addArrangedSubview:wrap];
        }
    }
    return card;
}

-(UIButton*)zenSettingsActionRowWithIcon:(NSString*)icon title:(NSString*)title action:(SEL)sel {
    UIButton *row = [UIButton buttonWithType:UIButtonTypeCustom];
    row.translatesAutoresizingMaskIntoConstraints = NO;
    if (sel) [row addTarget:self action:sel forControlEvents:UIControlEventTouchUpInside];

    UIImageView *iv = [UIImageView new];
    iv.translatesAutoresizingMaskIntoConstraints = NO;
    iv.image = [UIImage systemImageNamed:icon];
    iv.tintColor = [ZENTheme silver];
    iv.contentMode = UIViewContentModeScaleAspectFit;
    [row addSubview:iv];

    UILabel *tl = [UILabel new];
    tl.translatesAutoresizingMaskIntoConstraints = NO;
    tl.text = title;
    tl.font = [UIFont systemFontOfSize:14 weight:UIFontWeightBold];
    tl.textColor = [ZENTheme silverHi];
    [row addSubview:tl];

    UIImageView *ch = [UIImageView new];
    ch.translatesAutoresizingMaskIntoConstraints = NO;
    ch.image = [UIImage systemImageNamed:@"chevron.right"];
    ch.tintColor = [ZENTheme silverMute];
    ch.contentMode = UIViewContentModeScaleAspectFit;
    [row addSubview:ch];

    [NSLayoutConstraint activateConstraints:@[
        [iv.leadingAnchor constraintEqualToAnchor:row.leadingAnchor constant:16],
        [iv.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        [iv.widthAnchor constraintEqualToConstant:19],
        [iv.heightAnchor constraintEqualToConstant:19],
        [tl.leadingAnchor constraintEqualToAnchor:iv.trailingAnchor constant:12],
        [tl.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        [ch.trailingAnchor constraintEqualToAnchor:row.trailingAnchor constant:-16],
        [ch.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        [ch.widthAnchor constraintEqualToConstant:13],
        [ch.heightAnchor constraintEqualToConstant:13],
        [tl.trailingAnchor constraintLessThanOrEqualToAnchor:ch.leadingAnchor constant:-8],
        [row.heightAnchor constraintEqualToConstant:48],
    ]];
    return row;
}

-(UIView*)zenSettingsToggleRowWithIcon:(NSString*)icon title:(NSString*)title on:(BOOL)on tag:(NSInteger)tag {
    UIView *row = [UIView new];
    row.translatesAutoresizingMaskIntoConstraints = NO;

    UIImageView *iv = [UIImageView new];
    iv.translatesAutoresizingMaskIntoConstraints = NO;
    iv.image = [UIImage systemImageNamed:icon];
    iv.tintColor = [ZENTheme silver];
    iv.contentMode = UIViewContentModeScaleAspectFit;
    [row addSubview:iv];

    UILabel *tl = [UILabel new];
    tl.translatesAutoresizingMaskIntoConstraints = NO;
    tl.text = title;
    tl.font = [UIFont systemFontOfSize:14 weight:UIFontWeightBold];
    tl.textColor = [ZENTheme silverHi];
    [row addSubview:tl];

    UISwitch *sw = [UISwitch new];
    sw.translatesAutoresizingMaskIntoConstraints = NO;
    sw.on = on;
    sw.tag = tag;
    [ZENTheme styleSwitch:sw];
    [sw addTarget:self action:@selector(bgEffectsToggle:) forControlEvents:UIControlEventValueChanged];
    [row addSubview:sw];

    [NSLayoutConstraint activateConstraints:@[
        [iv.leadingAnchor constraintEqualToAnchor:row.leadingAnchor constant:16],
        [iv.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        [iv.widthAnchor constraintEqualToConstant:19],
        [iv.heightAnchor constraintEqualToConstant:19],
        [tl.leadingAnchor constraintEqualToAnchor:iv.trailingAnchor constant:12],
        [tl.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        [sw.trailingAnchor constraintEqualToAnchor:row.trailingAnchor constant:-16],
        [sw.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        [tl.trailingAnchor constraintLessThanOrEqualToAnchor:sw.leadingAnchor constant:-10],
        [row.heightAnchor constraintEqualToConstant:50],
    ]];
    return row;
}

-(void)bgEffectsToggle:(UISwitch*)sw {
    BOOL on = sw.on;
    [[NSUserDefaults standardUserDefaults] setBool:on forKey:@"zen_bg_effects"];
    [[NSUserDefaults standardUserDefaults] synchronize];
    // Keep the Settings and Appearance-page switches in sync.
    for (NSNumber *tn in @[@9101, @9102]) {
        UISwitch *other = (UISwitch*)[self.view viewWithTag:tn.integerValue];
        if ([other isKindOfClass:UISwitch.class] && other != sw) [other setOn:on animated:YES];
    }
    [UIView animateWithDuration:0.25 animations:^{
        UIView *bg = [self.view viewWithTag:7710];
        if (bg) bg.alpha = on ? 1.0 : 0.0;
        UIView *stars = [self.view viewWithTag:7711];
        if (stars) stars.alpha = on ? 1.0 : 0.0;
    }];
}

-(void)showAboutSettings {
    NSString *msg = [NSString stringWithFormat:
        @"ZEN FILZA\nVersion 3.0 · Black & Silver Glass\n\n"
        @"Online-managed games, categories and functions.\n"
        @"Pure deep-black with polished silver materials.\n\n"
        @"%@", @"Play Beyond Limits"];
    UIAlertController *a = [UIAlertController alertControllerWithTitle:@"ABOUT ZEN"
                                                               message:msg
                                                        preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"CLOSE" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:a animated:YES completion:nil];
}

-(void)settingsNavTap:(UIButton*)b {
    switch (b.tag) {
        case 0: [self pushDetail:[self buildAppearancePage] title:@"Appearance"]; break;
        case 1: [self pushDetail:[self buildNotificationsPage] title:@"Notifications"]; break;
        case 2: [self pushDetail:[self buildChannelPage] title:@"Official Channel"]; break;
        case 3: [self pushDetail:[self buildAboutPage] title:@"About ZEN"]; break;
        case 4: [self pushDetail:[self buildCachePage] title:@"Clear Caches"]; break;
        default: break;
    }
}

-(NSString*)zenEffectsKey { return @"zen_bg_effects"; }
-(BOOL)zenEffectsEnabled {
    if ([[NSUserDefaults standardUserDefaults] objectForKey:[self zenEffectsKey]])
        return [[NSUserDefaults standardUserDefaults] boolForKey:[self zenEffectsKey]];
    return YES; // effects ON by default
}

-(void)refreshNotificationPermissionStatus {
    __weak ZENMainVC *ws = self;
    [[UNUserNotificationCenter currentNotificationCenter] getNotificationSettingsWithCompletionHandler:^(UNNotificationSettings *settings) {
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong ZENMainVC *sv = ws;
            if (!sv) return;
            UILabel *l = (UILabel*)[sv->_detailView viewWithTag:7801];
            if (![l isKindOfClass:UILabel.class]) return;
            switch (settings.authorizationStatus) {
                case UNAuthorizationStatusAuthorized: l.text = @"System permission: Allowed"; l.textColor = [ZENTheme success]; break;
                case UNAuthorizationStatusDenied: l.text = @"System permission: Denied — enable in iOS Settings."; l.textColor = [ZENTheme danger]; break;
                case UNAuthorizationStatusProvisional: l.text = @"System permission: Provisional"; l.textColor = [ZENTheme warning]; break;
                default: l.text = @"System permission: Not determined"; l.textColor = [ZENTheme silverMute]; break;
            }
        });
    }];
}
-(void)notificationsToggle:(UISwitch*)sw {
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    [ud setBool:sw.on forKey:@"zen_notifications_enabled"];
    [ud synchronize];
    UIImpactFeedbackGenerator *h = [[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleLight];
    [h impactOccurred];
    if (sw.on) {
        // Request native iOS permission only when the user actually turns
        // notifications on. Allowed -> register device for system delivery.
        UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
        __weak ZENMainVC *ws = self;
        [center getNotificationSettingsWithCompletionHandler:^(UNNotificationSettings *settings) {
            if (settings.authorizationStatus == UNAuthorizationStatusNotDetermined) {
                [center requestAuthorizationWithOptions:(UNAuthorizationOptionAlert|UNAuthorizationOptionSound|UNAuthorizationOptionBadge) completionHandler:^(BOOL granted, NSError * _Nullable error) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        if (granted) [[UIApplication sharedApplication] registerForRemoteNotifications];
                        [ws refreshNotificationPermissionStatus];
                    });
                }];
            } else {
                BOOL allowed = (settings.authorizationStatus == UNAuthorizationStatusAuthorized || settings.authorizationStatus == UNAuthorizationStatusProvisional);
                dispatch_async(dispatch_get_main_queue(), ^{
                    if (allowed) [[UIApplication sharedApplication] registerForRemoteNotifications];
                    [ws refreshNotificationPermissionStatus];
                });
            }
        }];
    } else {
        [[UIApplication sharedApplication] unregisterForRemoteNotifications];
    }
    [self refreshNotificationPermissionStatus];
    [self showPopup:(sw.on ? @"NOTIFICATIONS ON" : @"NOTIFICATIONS OFF")];
}
-(void)openSystemNotificationSettings {
    NSURL *url = [NSURL URLWithString:UIApplicationOpenSettingsURLString];
    if (url) [[UIApplication sharedApplication] openURL:url options:@{} completionHandler:nil];
}

-(void)openOfficialChannel {
    NSString *u = _cfg.officialChannel;
    if (![u isKindOfClass:NSString.class] || !u.length || [u containsString:@"YOUR_CHANNEL_LINK"])
        u = @"https://t.me/zenpanels";
    NSURL *url = [NSURL URLWithString:u];
    if (url) [[UIApplication sharedApplication] openURL:url options:@{} completionHandler:nil];
}

-(void)changeThemeMode:(NSInteger)mode {
    BOOL light = (mode == 1);
    [ZENTheme setLightMode:light];
    [[NSUserDefaults standardUserDefaults] setBool:light forKey:@"zen_theme_light"];
    [[NSUserDefaults standardUserDefaults] synchronize];
    UIWindow *w = self.view.window;
    if (@available(iOS 13.0, *)) {
        w.overrideUserInterfaceStyle = light ? UIUserInterfaceStyleLight : UIUserInterfaceStyleDark;
    }
    [self showPopup:(light ? @"LIGHT THEME" : @"DARK THEME")];
    // Rebuild the main UI so every token-backed surface re-renders in the new mode.
    UIViewController *root = w.rootViewController;
    if ([root isKindOfClass:[ZENInjectorVC class]]) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.35 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [(ZENInjectorVC*)root showMain];
        });
    }
}

-(UIView*)buildSystemDashboardView {
    UIScrollView *sv = [UIScrollView new];
    sv.translatesAutoresizingMaskIntoConstraints = NO;
    sv.showsVerticalScrollIndicator = NO;
    sv.alwaysBounceVertical = YES;

    UIView *content = [UIView new];
    content.translatesAutoresizingMaskIntoConstraints = NO;
    [sv addSubview:content];

    UILabel *big = [UILabel new]; big.translatesAutoresizingMaskIntoConstraints = NO;
    big.text = @"Settings"; big.font = [UIFont systemFontOfSize:30 weight:UIFontWeightHeavy];
    big.textColor = [ZENTheme silverHi];
    [content addSubview:big];

    UILabel *sub = [UILabel new]; sub.translatesAutoresizingMaskIntoConstraints = NO;
    sub.text = @"Appearance · Notifications · Info"; sub.font = [ZENTheme bodyFont]; sub.textColor = [ZENTheme silverMute];
    [content addSubview:sub];

    UIButton *r0 = [self zenSettingsActionRowWithIcon:@"paintpalette.fill" title:@"Appearance" action:@selector(settingsNavTap:)];
    r0.tag = 0;
    UIButton *r1 = [self zenSettingsActionRowWithIcon:@"bell.badge.fill" title:@"Notifications" action:@selector(settingsNavTap:)];
    r1.tag = 1;
    UIButton *r2 = [self zenSettingsActionRowWithIcon:@"paperplane.fill" title:@"Official Channel" action:@selector(settingsNavTap:)];
    r2.tag = 2;
    UIButton *r3 = [self zenSettingsActionRowWithIcon:@"info.circle.fill" title:@"About ZEN" action:@selector(settingsNavTap:)];
    r3.tag = 3;
    UIButton *r4 = [self zenSettingsActionRowWithIcon:@"trash.fill" title:@"Clear Caches" action:@selector(settingsNavTap:)];
    r4.tag = 4;
    UIView *navCard = [self zenGroupedCardWithRows:@[r0, r1, r2, r3, r4]];
    [content addSubview:navCard];

    UILabel *fxLbl = [self zenSectionLabel:@"BACKGROUND EFFECTS"];
    [content addSubview:fxLbl];
    UIView *fxRow = [self zenSettingsToggleRowWithIcon:@"sparkles" title:@"Moving Silver Stars" on:[self zenEffectsEnabled] tag:9101];
    UIView *fxCard = [self zenGroupedCardWithRows:@[fxRow]];
    [content addSubview:fxCard];

    UILabel *dev = [UILabel new]; dev.translatesAutoresizingMaskIntoConstraints = NO;
    dev.text = @"DEVELOPER · SHAFAY"; dev.font = [UIFont monospacedSystemFontOfSize:9.5 weight:UIFontWeightBold];
    dev.textColor = [ZENTheme silverMute]; dev.textAlignment = NSTextAlignmentCenter;
    [content addSubview:dev];

    [NSLayoutConstraint activateConstraints:@[
        [content.topAnchor constraintEqualToAnchor:sv.topAnchor],
        [content.bottomAnchor constraintEqualToAnchor:sv.bottomAnchor],
        [content.leadingAnchor constraintEqualToAnchor:sv.leadingAnchor],
        [content.trailingAnchor constraintEqualToAnchor:sv.trailingAnchor],
        [content.widthAnchor constraintEqualToAnchor:sv.widthAnchor],

        [big.topAnchor constraintEqualToAnchor:content.topAnchor constant:14],
        [big.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:2],
        [sub.topAnchor constraintEqualToAnchor:big.bottomAnchor constant:4],
        [sub.leadingAnchor constraintEqualToAnchor:big.leadingAnchor],

        [navCard.topAnchor constraintEqualToAnchor:sub.bottomAnchor constant:18],
        [navCard.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [navCard.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],

        [fxLbl.topAnchor constraintEqualToAnchor:navCard.bottomAnchor constant:22],
        [fxLbl.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:4],
        [fxCard.topAnchor constraintEqualToAnchor:fxLbl.bottomAnchor constant:7],
        [fxCard.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [fxCard.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],

        [dev.topAnchor constraintEqualToAnchor:fxCard.bottomAnchor constant:24],
        [dev.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [dev.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        [dev.bottomAnchor constraintEqualToAnchor:content.bottomAnchor constant:-18],
    ]];
    return sv;
}

#pragma mark - Appearance page

-(UIView*)buildAppearancePage {
    UIScrollView *sv = [UIScrollView new];
    sv.translatesAutoresizingMaskIntoConstraints = NO;
    sv.showsVerticalScrollIndicator = NO;
    UIView *c = [UIView new]; c.translatesAutoresizingMaskIntoConstraints = NO; [sv addSubview:c];

    UILabel *themeLbl = [self zenSectionLabel:@"THEME"];
    [c addSubview:themeLbl];

    UISegmentedControl *seg = [[UISegmentedControl alloc] initWithItems:@[@"Dark", @"Light"]];
    seg.translatesAutoresizingMaskIntoConstraints = NO;
    seg.selectedSegmentIndex = [ZENTheme isLightMode] ? 1 : 0;
    [ZENTheme styleSegmentedControl:seg];
    [seg addTarget:self action:@selector(appearanceSegmentChanged:) forControlEvents:UIControlEventValueChanged];
    [c addSubview:seg];

    UILabel *themeNote = [UILabel new]; themeNote.translatesAutoresizingMaskIntoConstraints = NO;
    themeNote.text = @"Dark is the default. Light uses the same silver glass design system.";
    themeNote.font = [ZENTheme captionFont]; themeNote.textColor = [ZENTheme silverMute];
    themeNote.numberOfLines = 0;
    [c addSubview:themeNote];

    UILabel *fxLbl = [self zenSectionLabel:@"BACKGROUND EFFECTS"];
    [c addSubview:fxLbl];
    UIView *fxRow = [self zenSettingsToggleRowWithIcon:@"sparkles" title:@"Moving Silver Stars" on:[self zenEffectsEnabled] tag:9102];
    UIView *fxCard = [self zenGroupedCardWithRows:@[fxRow]];
    [c addSubview:fxCard];

    UILabel *note = [UILabel new]; note.translatesAutoresizingMaskIntoConstraints = NO;
    note.text = @"Effects keep the animated silver starfield visible behind the translucent glass. Turning them off reduces motion and GPU use.";
    note.font = [ZENTheme captionFont]; note.textColor = [ZENTheme silverMute]; note.numberOfLines = 0;
    [c addSubview:note];

    [NSLayoutConstraint activateConstraints:@[
        [c.topAnchor constraintEqualToAnchor:sv.topAnchor], [c.bottomAnchor constraintEqualToAnchor:sv.bottomAnchor],
        [c.leadingAnchor constraintEqualToAnchor:sv.leadingAnchor], [c.trailingAnchor constraintEqualToAnchor:sv.trailingAnchor],
        [c.widthAnchor constraintEqualToAnchor:sv.widthAnchor],

        [themeLbl.topAnchor constraintEqualToAnchor:c.topAnchor constant:16],
        [themeLbl.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:4],
        [seg.topAnchor constraintEqualToAnchor:themeLbl.bottomAnchor constant:8],
        [seg.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [seg.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],
        [seg.heightAnchor constraintEqualToConstant:40],
        [themeNote.topAnchor constraintEqualToAnchor:seg.bottomAnchor constant:10],
        [themeNote.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:4],
        [themeNote.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-4],

        [fxLbl.topAnchor constraintEqualToAnchor:themeNote.bottomAnchor constant:22],
        [fxLbl.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:4],
        [fxCard.topAnchor constraintEqualToAnchor:fxLbl.bottomAnchor constant:7],
        [fxCard.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [fxCard.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],

        [note.topAnchor constraintEqualToAnchor:fxCard.bottomAnchor constant:12],
        [note.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:4],
        [note.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-4],
        [note.bottomAnchor constraintLessThanOrEqualToAnchor:c.bottomAnchor constant:-20],
    ]];
    return sv;
}
-(void)appearanceSegmentChanged:(UISegmentedControl*)seg {
    [self changeThemeMode:seg.selectedSegmentIndex];
}

#pragma mark - Notifications page

-(UIView*)buildNotificationsPage {
    UIScrollView *sv = [UIScrollView new];
    sv.translatesAutoresizingMaskIntoConstraints = NO;
    sv.showsVerticalScrollIndicator = NO;
    UIView *c = [UIView new]; c.translatesAutoresizingMaskIntoConstraints = NO; [sv addSubview:c];

    BOOL enabled = YES;
    if ([[NSUserDefaults standardUserDefaults] objectForKey:@"zen_notifications_enabled"])
        enabled = [[NSUserDefaults standardUserDefaults] boolForKey:@"zen_notifications_enabled"];

    UIView *toggleRow = [UIView new]; toggleRow.translatesAutoresizingMaskIntoConstraints = NO;
    UIImageView *ic = [UIImageView new]; ic.translatesAutoresizingMaskIntoConstraints = NO;
    ic.image = [UIImage systemImageNamed:@"bell.badge.fill"]; ic.tintColor = [ZENTheme silver];
    ic.contentMode = UIViewContentModeScaleAspectFit;
    [toggleRow addSubview:ic];
    UILabel *tl = [UILabel new]; tl.translatesAutoresizingMaskIntoConstraints = NO; tl.text = @"Online Notifications";
    tl.font = [UIFont systemFontOfSize:14 weight:UIFontWeightBold]; tl.textColor = [ZENTheme silverHi];
    [toggleRow addSubview:tl];
    UISwitch *sw = [UISwitch new]; sw.translatesAutoresizingMaskIntoConstraints = NO; sw.on = enabled;
    [ZENTheme styleSwitch:sw];
    [sw addTarget:self action:@selector(notificationsToggle:) forControlEvents:UIControlEventValueChanged];
    [toggleRow addSubview:sw];
    [NSLayoutConstraint activateConstraints:@[
        [ic.leadingAnchor constraintEqualToAnchor:toggleRow.leadingAnchor constant:16],
        [ic.centerYAnchor constraintEqualToAnchor:toggleRow.centerYAnchor],
        [ic.widthAnchor constraintEqualToConstant:19], [ic.heightAnchor constraintEqualToConstant:19],
        [tl.leadingAnchor constraintEqualToAnchor:ic.trailingAnchor constant:12],
        [tl.centerYAnchor constraintEqualToAnchor:toggleRow.centerYAnchor],
        [sw.trailingAnchor constraintEqualToAnchor:toggleRow.trailingAnchor constant:-16],
        [sw.centerYAnchor constraintEqualToAnchor:toggleRow.centerYAnchor],
        [tl.trailingAnchor constraintLessThanOrEqualToAnchor:sw.leadingAnchor constant:-10],
        [toggleRow.heightAnchor constraintEqualToConstant:50],
    ]];
    UIView *card = [self zenGroupedCardWithRows:@[toggleRow]];
    [c addSubview:card];

    UILabel *status = [UILabel new]; status.tag = 7801; status.translatesAutoresizingMaskIntoConstraints = NO;
    status.text = @"System permission: checking…"; status.font = [ZENTheme captionFont]; status.textColor = [ZENTheme silverMute];
    status.numberOfLines = 0;
    [c addSubview:status];

    UIButton *viewAll = [self zenActionButton:@"VIEW ONLINE NOTIFICATIONS" icon:@"tray.full.fill" style:1];
    [viewAll addTarget:self action:@selector(openNotificationsModal) forControlEvents:UIControlEventTouchUpInside];
    [c addSubview:viewAll];

    UIButton *sysBtn = [self zenActionButton:@"SYSTEM NOTIFICATION SETTINGS" icon:@"gearshape.fill" style:1];
    [sysBtn addTarget:self action:@selector(openSystemNotificationSettings) forControlEvents:UIControlEventTouchUpInside];
    [c addSubview:sysBtn];

    UILabel *note = [UILabel new]; note.translatesAutoresizingMaskIntoConstraints = NO;
    note.text = @"Notifications are managed from the Shafay dashboard. Turning this off stops both in-app and iPhone system delivery of online notices.";
    note.font = [ZENTheme captionFont]; note.textColor = [ZENTheme silverMute]; note.numberOfLines = 0;
    [c addSubview:note];

    [NSLayoutConstraint activateConstraints:@[
        [c.topAnchor constraintEqualToAnchor:sv.topAnchor], [c.bottomAnchor constraintEqualToAnchor:sv.bottomAnchor],
        [c.leadingAnchor constraintEqualToAnchor:sv.leadingAnchor], [c.trailingAnchor constraintEqualToAnchor:sv.trailingAnchor],
        [c.widthAnchor constraintEqualToAnchor:sv.widthAnchor],

        [card.topAnchor constraintEqualToAnchor:c.topAnchor constant:16],
        [card.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [card.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],
        [status.topAnchor constraintEqualToAnchor:card.bottomAnchor constant:12],
        [status.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:6], [status.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-6],
        [viewAll.topAnchor constraintEqualToAnchor:status.bottomAnchor constant:18],
        [viewAll.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [viewAll.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],
        [viewAll.heightAnchor constraintEqualToConstant:52],
        [sysBtn.topAnchor constraintEqualToAnchor:viewAll.bottomAnchor constant:10],
        [sysBtn.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [sysBtn.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],
        [sysBtn.heightAnchor constraintEqualToConstant:52],
        [note.topAnchor constraintEqualToAnchor:sysBtn.bottomAnchor constant:14],
        [note.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:4], [note.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-4],
        [note.bottomAnchor constraintLessThanOrEqualToAnchor:c.bottomAnchor constant:-20],
    ]];
    dispatch_async(dispatch_get_main_queue(), ^{ [self refreshNotificationPermissionStatus]; });
    return sv;
}

#pragma mark - Official Channel page

-(UIView*)buildChannelPage {
    UIScrollView *sv = [UIScrollView new];
    sv.translatesAutoresizingMaskIntoConstraints = NO;
    sv.showsVerticalScrollIndicator = NO;
    UIView *c = [UIView new]; c.translatesAutoresizingMaskIntoConstraints = NO; [sv addSubview:c];

    UIView *hero = ZENGlassView(22); hero.translatesAutoresizingMaskIntoConstraints = NO; hero.backgroundColor = [ZENTheme black12];
    [c addSubview:hero];
    UIImageView *ic = [UIImageView new]; ic.translatesAutoresizingMaskIntoConstraints = NO;
    ic.image = [UIImage systemImageNamed:@"paperplane.circle.fill"]; ic.tintColor = [ZENTheme silver];
    ic.contentMode = UIViewContentModeScaleAspectFit;
    [hero addSubview:ic];
    UILabel *t = [UILabel new]; t.translatesAutoresizingMaskIntoConstraints = NO; t.text = @"Official Channel";
    t.font = [UIFont systemFontOfSize:19 weight:UIFontWeightBlack]; t.textColor = [ZENTheme silverHi]; t.textAlignment = NSTextAlignmentCenter;
    [hero addSubview:t];
    UILabel *d = [UILabel new]; d.translatesAutoresizingMaskIntoConstraints = NO;
    d.text = @"Updates, releases, support and announcements."; d.font = [ZENTheme captionFont]; d.textColor = [ZENTheme silverMute];
    d.textAlignment = NSTextAlignmentCenter; d.numberOfLines = 0;
    [hero addSubview:d];
    UIButton *open = [self zenActionButton:@"OPEN CHANNEL" icon:@"arrow.up.right.square.fill" style:0];
    [open addTarget:self action:@selector(openOfficialChannel) forControlEvents:UIControlEventTouchUpInside];
    [hero addSubview:open];

    [NSLayoutConstraint activateConstraints:@[
        [c.topAnchor constraintEqualToAnchor:sv.topAnchor], [c.bottomAnchor constraintEqualToAnchor:sv.bottomAnchor],
        [c.leadingAnchor constraintEqualToAnchor:sv.leadingAnchor], [c.trailingAnchor constraintEqualToAnchor:sv.trailingAnchor],
        [c.widthAnchor constraintEqualToAnchor:sv.widthAnchor],
        [hero.topAnchor constraintEqualToAnchor:c.topAnchor constant:24],
        [hero.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [hero.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],
        [ic.topAnchor constraintEqualToAnchor:hero.topAnchor constant:26], [ic.centerXAnchor constraintEqualToAnchor:hero.centerXAnchor],
        [ic.widthAnchor constraintEqualToConstant:64], [ic.heightAnchor constraintEqualToConstant:64],
        [t.topAnchor constraintEqualToAnchor:ic.bottomAnchor constant:14], [t.leadingAnchor constraintEqualToAnchor:hero.leadingAnchor constant:16], [t.trailingAnchor constraintEqualToAnchor:hero.trailingAnchor constant:-16],
        [d.topAnchor constraintEqualToAnchor:t.bottomAnchor constant:6], [d.leadingAnchor constraintEqualToAnchor:hero.leadingAnchor constant:24], [d.trailingAnchor constraintEqualToAnchor:hero.trailingAnchor constant:-24],
        [open.topAnchor constraintEqualToAnchor:d.bottomAnchor constant:20], [open.leadingAnchor constraintEqualToAnchor:hero.leadingAnchor constant:18], [open.trailingAnchor constraintEqualToAnchor:hero.trailingAnchor constant:-18], [open.heightAnchor constraintEqualToConstant:52],
        [open.bottomAnchor constraintEqualToAnchor:hero.bottomAnchor constant:-22],
        [hero.bottomAnchor constraintLessThanOrEqualToAnchor:c.bottomAnchor constant:-20],
    ]];
    return sv;
}

#pragma mark - About page

-(UIView*)buildAboutPage {
    UIScrollView *sv = [UIScrollView new];
    sv.translatesAutoresizingMaskIntoConstraints = NO;
    sv.showsVerticalScrollIndicator = NO;
    UIView *c = [UIView new]; c.translatesAutoresizingMaskIntoConstraints = NO; [sv addSubview:c];

    UIImageView *logo = [[UIImageView alloc] initWithImage:ZENLogoImage()];
    logo.translatesAutoresizingMaskIntoConstraints = NO; logo.contentMode = UIViewContentModeScaleAspectFill;
    logo.layer.cornerRadius = 26; logo.layer.masksToBounds = YES;
    logo.layer.borderWidth = 1.2; logo.layer.borderColor = [ZENTheme hairlineStrong].CGColor;
    [c addSubview:logo];

    UILabel *name = [UILabel new]; name.translatesAutoresizingMaskIntoConstraints = NO; name.text = @"ZEN";
    name.font = [UIFont systemFontOfSize:28 weight:UIFontWeightHeavy]; name.textColor = [ZENTheme silverHi];
    [c addSubview:name];
    NSString *ver = _cfg.version.length ? _cfg.version : @"3.0";
    UILabel *verL = [UILabel new]; verL.translatesAutoresizingMaskIntoConstraints = NO;
    verL.text = [NSString stringWithFormat:@"Version %@", ver];
    verL.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightBold]; verL.textColor = [ZENTheme silverMute];
    [c addSubview:verL];

    UIView *card = ZENGlassView(18); card.translatesAutoresizingMaskIntoConstraints = NO; card.backgroundColor = [ZENTheme black12];
    [c addSubview:card];
    UILabel *dCap = [UILabel new]; dCap.translatesAutoresizingMaskIntoConstraints = NO; dCap.text = @"DEVELOPER";
    dCap.font = [UIFont monospacedSystemFontOfSize:9.5 weight:UIFontWeightBold]; dCap.textColor = [ZENTheme silverMute];
    [card addSubview:dCap];
    UILabel *dName = [UILabel new]; dName.translatesAutoresizingMaskIntoConstraints = NO; dName.text = @"Shafay";
    dName.font = [UIFont systemFontOfSize:20 weight:UIFontWeightBlack]; dName.textColor = [ZENTheme silverHi];
    [card addSubview:dName];
    UILabel *about = [UILabel new]; about.translatesAutoresizingMaskIntoConstraints = NO;
    about.text = @"Premium game enhancement client with online-managed games, categories and functions. Pure deep black, polished silver and iOS-style translucent glass.";
    about.font = [ZENTheme bodyFont]; about.textColor = [ZENTheme silverMid]; about.numberOfLines = 0;
    [card addSubview:about];

    UIButton *channel = [self zenActionButton:@"OFFICIAL CHANNEL" icon:@"paperplane.fill" style:1];
    [channel addTarget:self action:@selector(openOfficialChannel) forControlEvents:UIControlEventTouchUpInside];
    [c addSubview:channel];

    [NSLayoutConstraint activateConstraints:@[
        [c.topAnchor constraintEqualToAnchor:sv.topAnchor], [c.bottomAnchor constraintEqualToAnchor:sv.bottomAnchor],
        [c.leadingAnchor constraintEqualToAnchor:sv.leadingAnchor], [c.trailingAnchor constraintEqualToAnchor:sv.trailingAnchor],
        [c.widthAnchor constraintEqualToAnchor:sv.widthAnchor],

        [logo.topAnchor constraintEqualToAnchor:c.topAnchor constant:26], [logo.centerXAnchor constraintEqualToAnchor:c.centerXAnchor],
        [logo.widthAnchor constraintEqualToConstant:84], [logo.heightAnchor constraintEqualToConstant:84],
        [name.topAnchor constraintEqualToAnchor:logo.bottomAnchor constant:14], [name.centerXAnchor constraintEqualToAnchor:c.centerXAnchor],
        [verL.topAnchor constraintEqualToAnchor:name.bottomAnchor constant:5], [verL.centerXAnchor constraintEqualToAnchor:c.centerXAnchor],

        [card.topAnchor constraintEqualToAnchor:verL.bottomAnchor constant:22],
        [card.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [card.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],
        [dCap.topAnchor constraintEqualToAnchor:card.topAnchor constant:16], [dCap.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [dName.topAnchor constraintEqualToAnchor:dCap.bottomAnchor constant:4], [dName.leadingAnchor constraintEqualToAnchor:dCap.leadingAnchor],
        [about.topAnchor constraintEqualToAnchor:dName.bottomAnchor constant:10], [about.leadingAnchor constraintEqualToAnchor:dName.leadingAnchor],
        [about.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [about.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-16],

        [channel.topAnchor constraintEqualToAnchor:card.bottomAnchor constant:18],
        [channel.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [channel.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],
        [channel.heightAnchor constraintEqualToConstant:52],
        [channel.bottomAnchor constraintEqualToAnchor:c.bottomAnchor constant:-20],
    ]];
    return sv;
}

#pragma mark - Clear Caches page

-(UIView*)buildCachePage {
    UIScrollView *sv = [UIScrollView new];
    sv.translatesAutoresizingMaskIntoConstraints = NO;
    sv.showsVerticalScrollIndicator = NO;
    UIView *c = [UIView new]; c.translatesAutoresizingMaskIntoConstraints = NO; [sv addSubview:c];

    UILabel *note = [UILabel new]; note.translatesAutoresizingMaskIntoConstraints = NO;
    note.text = @"Remove downloaded game cache for the selected client. This does not affect your license or injected files.";
    note.font = [ZENTheme captionFont]; note.textColor = [ZENTheme silverMute]; note.numberOfLines = 0;
    [c addSubview:note];

    _cleanCacheBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    _cleanCacheBtn.translatesAutoresizingMaskIntoConstraints = NO;
    _cleanCacheBtn.backgroundColor = [ZENTheme glassFillHi];
    _cleanCacheBtn.layer.cornerRadius = 14; _cleanCacheBtn.layer.borderWidth = 1.1;
    _cleanCacheBtn.layer.borderColor = [ZENTheme hairlineStrong].CGColor;
    [_cleanCacheBtn setTitleColor:[ZENTheme silverHi] forState:0];
    _cleanCacheBtn.titleLabel.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightBlack];
    [_cleanCacheBtn addTarget:self action:@selector(cleanGameCacheTap:) forControlEvents:UIControlEventTouchUpInside];
    [c addSubview:_cleanCacheBtn];

    _cacheSpin = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    _cacheSpin.translatesAutoresizingMaskIntoConstraints = NO; _cacheSpin.hidesWhenStopped = YES;
    [_cleanCacheBtn addSubview:_cacheSpin];

    _cacheStatusLbl = [UILabel new]; _cacheStatusLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _cacheStatusLbl.text = @"Ready to clean cache"; _cacheStatusLbl.font = [ZENTheme captionFont];
    _cacheStatusLbl.textColor = [ZENTheme silverMid]; _cacheStatusLbl.numberOfLines = 0;
    [c addSubview:_cacheStatusLbl];

    UIButton *n = [UIButton buttonWithType:UIButtonTypeSystem];
    n.translatesAutoresizingMaskIntoConstraints = NO; n.backgroundColor = [ZENTheme glassFillHi];
    n.layer.cornerRadius = 14; n.layer.borderWidth = 1;
    n.layer.borderColor = [[ZENTheme success] colorWithAlphaComponent:.72].CGColor;
    [n setTitle:@"CLEAR FF NORMAL CACHE" forState:0]; [n setTitleColor:[ZENTheme success] forState:0];
    n.titleLabel.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightBlack]; n.tag = 100;
    [n addTarget:self action:@selector(cleanGameCacheTap:) forControlEvents:UIControlEventTouchUpInside];
    [c addSubview:n];

    UIButton *m = [UIButton buttonWithType:UIButtonTypeSystem];
    m.translatesAutoresizingMaskIntoConstraints = NO; m.backgroundColor = [ZENTheme glassFillHi];
    m.layer.cornerRadius = 14; m.layer.borderWidth = 1;
    m.layer.borderColor = [[ZENTheme success] colorWithAlphaComponent:.72].CGColor;
    [m setTitle:@"CLEAR FF MAX CACHE" forState:0]; [m setTitleColor:[ZENTheme success] forState:0];
    m.titleLabel.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightBlack]; m.tag = 101;
    [m addTarget:self action:@selector(cleanGameCacheTap:) forControlEvents:UIControlEventTouchUpInside];
    [c addSubview:m];

    [self refreshModeLabels];

    [NSLayoutConstraint activateConstraints:@[
        [c.topAnchor constraintEqualToAnchor:sv.topAnchor], [c.bottomAnchor constraintEqualToAnchor:sv.bottomAnchor],
        [c.leadingAnchor constraintEqualToAnchor:sv.leadingAnchor], [c.trailingAnchor constraintEqualToAnchor:sv.trailingAnchor],
        [c.widthAnchor constraintEqualToAnchor:sv.widthAnchor],

        [note.topAnchor constraintEqualToAnchor:c.topAnchor constant:16],
        [note.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:4], [note.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-4],

        [_cleanCacheBtn.topAnchor constraintEqualToAnchor:note.bottomAnchor constant:16],
        [_cleanCacheBtn.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [_cleanCacheBtn.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],
        [_cleanCacheBtn.heightAnchor constraintEqualToConstant:48],
        [_cacheSpin.trailingAnchor constraintEqualToAnchor:_cleanCacheBtn.trailingAnchor constant:-14],
        [_cacheSpin.centerYAnchor constraintEqualToAnchor:_cleanCacheBtn.centerYAnchor],

        [_cacheStatusLbl.topAnchor constraintEqualToAnchor:_cleanCacheBtn.bottomAnchor constant:8],
        [_cacheStatusLbl.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:4],
        [_cacheStatusLbl.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-4],

        [n.topAnchor constraintEqualToAnchor:_cacheStatusLbl.bottomAnchor constant:16],
        [n.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [n.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],
        [n.heightAnchor constraintEqualToConstant:48],
        [m.topAnchor constraintEqualToAnchor:n.bottomAnchor constant:10],
        [m.leadingAnchor constraintEqualToAnchor:c.leadingAnchor], [m.trailingAnchor constraintEqualToAnchor:c.trailingAnchor],
        [m.heightAnchor constraintEqualToConstant:48],
        [m.bottomAnchor constraintLessThanOrEqualToAnchor:c.bottomAnchor constant:-20],
    ]];
    return sv;
}

-(void)updateLiveClock {
    NSDate *now = [NSDate date];
    NSCalendar *cal = [NSCalendar currentCalendar];
    NSDateComponents *dc = [cal components:(NSCalendarUnitHour|NSCalendarUnitMinute|NSCalendarUnitSecond) fromDate:now];
    CGFloat secA = (dc.second / 60.0) * 2.0 * M_PI;
    CGFloat minA = ((dc.minute + dc.second / 60.0) / 60.0) * 2.0 * M_PI;
    CGFloat hrA  = (((dc.hour % 12) + dc.minute / 60.0) / 12.0) * 2.0 * M_PI;
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    _secHand.transform = CATransform3DMakeRotation(secA, 0, 0, 1);
    _minHand.transform = CATransform3DMakeRotation(minA, 0, 0, 1);
    _hrHand.transform  = CATransform3DMakeRotation(hrA, 0, 0, 1);
    [CATransaction commit];

    NSString *expRaw = [[NSUserDefaults standardUserDefaults] stringForKey:kKeyExpiresAt] ?: @"";
    if (!expRaw.length || [expRaw.uppercaseString containsString:@"PERM"] || [expRaw.uppercaseString containsString:@"LIFE"]) {
        _timerLbl.text = @"LIFETIME";
        _timerStatusLbl.text = @"ΓùÅ UNLIMITED ACCESS";
        _timerStatusLbl.textColor = ZENGreen;
        return;
    }
    NSDate *expDate = nil;
    if ([expRaw doubleValue] > 1000000000) {
        expDate = [NSDate dateWithTimeIntervalSince1970:[expRaw doubleValue]];
    } else {
        NSArray *fmts = @[@"yyyy-MM-dd'T'HH:mm:ss", @"yyyy-MM-dd HH:mm:ss", @"yyyy-MM-dd"];
        NSDateFormatter *df = [NSDateFormatter new];
        df.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
        for (NSString *f in fmts) {
            df.dateFormat = f;
            expDate = [df dateFromString:[expRaw substringToIndex:MIN(expRaw.length, f.length)]];
            if (expDate) break;
        }
    }
    if (!expDate) {
        _timerLbl.text = expRaw;
        _timerStatusLbl.text = @"ΓùÅ ACTIVE";
        _timerStatusLbl.textColor = ZENGreen;
        return;
    }
    NSTimeInterval rem = [expDate timeIntervalSinceDate:now];
    if (rem <= 0) {
        _timerLbl.text = @"00:00:00";
        _timerStatusLbl.text = @"ΓùÅ EXPIRED";
        _timerStatusLbl.textColor = [ZENTheme danger];
    } else {
        NSInteger d = (NSInteger)(rem / 86400);
        NSInteger h = ((NSInteger)rem % 86400) / 3600;
        NSInteger m = ((NSInteger)rem % 3600) / 60;
        NSInteger s = (NSInteger)rem % 60;
        _timerLbl.text = (d > 0) ? [NSString stringWithFormat:@"%ldd %02ld:%02ld:%02ld", (long)d, (long)h, (long)m, (long)s]
                                 : [NSString stringWithFormat:@"%02ld:%02ld:%02ld", (long)h, (long)m, (long)s];
        _timerStatusLbl.text = @"ΓùÅ LIVE COUNTDOWN";
        _timerStatusLbl.textColor = ZENGreen;
    }
}

static BOOL ZENShownChannelGate = NO;

-(void)processNotificationsAndNotice:(ZENConfig*)c {
    if (c.channelGateEnabled && !ZENShownChannelGate && ![self.view viewWithTag:9899]) {
        ZENShownChannelGate = YES;
        dispatch_async(dispatch_get_main_queue(), ^{ [self showJoinChannelGateModal]; });
    }
    if (c.deviceBanned) {
        UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"DEVICE BANNED"
            message:@"This device has been permanently banned by Admin." preferredStyle:UIAlertControllerStyleAlert];
        [self presentViewController:ac animated:YES completion:nil];
        return;
    }
    NSString *ackNotice = [[NSUserDefaults standardUserDefaults] stringForKey:@"jester_ack_notice"] ?: @"";
    if (c.notice.length > 0 && ![ackNotice isEqualToString:c.notice] && !objc_getAssociatedObject(self, "JesterNoticeShown")) {
        objc_setAssociatedObject(self, "JesterNoticeShown", c.notice, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        [self showNoticeModalWithTitle:@"NOTICE" body:c.notice];
    }
    BOOL zenNotifEnabled = YES;
    if ([[NSUserDefaults standardUserDefaults] objectForKey:@"zen_notifications_enabled"])
        zenNotifEnabled = [[NSUserDefaults standardUserDefaults] boolForKey:@"zen_notifications_enabled"];
    if (zenNotifEnabled && c.notifications.count > 0) {
        UNUserNotificationCenter *center = [UNUserNotificationCenter currentNotificationCenter];
        void (^scheduleBlock)(BOOL) = ^(BOOL canSystemBanner) {
            NSMutableArray *seen = [[[NSUserDefaults standardUserDefaults] arrayForKey:@"jester_seen_notifs"] mutableCopy] ?: [NSMutableArray array];
            BOOL hasCaf = [[NSBundle mainBundle] pathForResource:@"jester_notif" ofType:@"caf"].length > 0;
            NSMutableArray *toSave = [seen mutableCopy];
            for (NSDictionary *n in c.notifications) {
                NSString *nid = [NSString stringWithFormat:@"%@", n[@"id"] ?: @""];
                if (!nid.length || [seen containsObject:nid]) continue;
                [toSave addObject:nid];
                NSString *tStr = [n[@"title"] isKindOfClass:NSString.class] ? n[@"title"] : @"ZEN";
                NSString *bStr = [n[@"body"] isKindOfClass:NSString.class] ? n[@"body"] : @"";
                if (canSystemBanner) {
                    UNMutableNotificationContent *content = [UNMutableNotificationContent new];
                    content.title = tStr;
                    content.body = bStr;
                    content.sound = hasCaf ? [UNNotificationSound soundNamed:@"jester_notif.caf"] : [UNNotificationSound defaultSound];
                    UNTimeIntervalNotificationTrigger *trig = [UNTimeIntervalNotificationTrigger triggerWithTimeInterval:0.5 repeats:NO];
                    UNNotificationRequest *req = [UNNotificationRequest requestWithIdentifier:[@"jester_" stringByAppendingString:nid] content:content trigger:trig];
                    [center addNotificationRequest:req withCompletionHandler:^(NSError * _Nullable err) {
                        if (!err) {
                            dispatch_async(dispatch_get_main_queue(), ^{
                                if ([UIApplication sharedApplication].applicationState == UIApplicationStateActive) {
                                    ZENPlay(@"jester_notif");
                                }
                            });
                        }
                    }];
                } else {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        ZENPlay(@"jester_notif");
                    });
                }
            }
            if (toSave.count > 50) [toSave removeObjectsInRange:NSMakeRange(0, toSave.count - 50)];
            [[NSUserDefaults standardUserDefaults] setObject:toSave forKey:@"jester_seen_notifs"];
            [[NSUserDefaults standardUserDefaults] synchronize];
        };
        [center getNotificationSettingsWithCompletionHandler:^(UNNotificationSettings * _Nonnull settings) {
            if (settings.authorizationStatus == UNAuthorizationStatusNotDetermined) {
                [center requestAuthorizationWithOptions:(UNAuthorizationOptionAlert|UNAuthorizationOptionSound|UNAuthorizationOptionBadge) completionHandler:^(BOOL granted, NSError * _Nullable error) {
                    scheduleBlock(granted);
                }];
            } else {
                BOOL ok = (settings.authorizationStatus == UNAuthorizationStatusAuthorized || settings.authorizationStatus == UNAuthorizationStatusProvisional);
                scheduleBlock(ok);
            }
        }];
    }
}
-(void)showJoinChannelGateModal {
    UIView *bg = [[UIView alloc] initWithFrame:self.view.bounds];
    bg.backgroundColor = [UIColor colorWithWhite:0 alpha:0.82]; bg.alpha = 0; bg.tag = 9899;
    UIView *card = [UIView new]; card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [ZENTheme black12];
    card.layer.cornerRadius = 22; card.layer.borderWidth = 1.4; card.layer.borderColor = ZENRed.CGColor;
    card.layer.shadowColor = ZENRed.CGColor; card.layer.shadowRadius = 22; card.layer.shadowOpacity = 0.55; card.layer.shadowOffset = CGSizeZero;
    [bg addSubview:card];

    UILabel *tLbl = [UILabel new]; tLbl.translatesAutoresizingMaskIntoConstraints = NO;
    tLbl.text = @"JOIN OFFICIAL CHANNEL"; tLbl.font = [UIFont systemFontOfSize:17 weight:UIFontWeightBlack];
    tLbl.textColor = [ZENTheme silverHi]; tLbl.textAlignment = NSTextAlignmentCenter;
    [card addSubview:tLbl];

    UILabel *mLbl = [UILabel new]; mLbl.translatesAutoresizingMaskIntoConstraints = NO;
    mLbl.text = @"Join our official WhatsApp Channel for updates, configs & support.";
    mLbl.font = [UIFont systemFontOfSize:13 weight:UIFontWeightMedium];
    mLbl.textColor = [ZENTheme silverMid]; mLbl.textAlignment = NSTextAlignmentCenter; mLbl.numberOfLines = 0;
    [card addSubview:mLbl];

    UIButton *joinBtn = [UIButton buttonWithType:UIButtonTypeSystem]; joinBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [joinBtn setTitle:@"JOIN CHANNEL" forState:0];
    [joinBtn setTitleColor:[ZENTheme black05] forState:0];
    joinBtn.titleLabel.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightBlack];
    joinBtn.backgroundColor = ZENRed; joinBtn.layer.cornerRadius = 14;
    [ZENTheme applySilverPrimaryButton:joinBtn radius:14];
    [joinBtn addTarget:self action:@selector(openHardcodedChannelAction) forControlEvents:UIControlEventTouchUpInside];
    [card addSubview:joinBtn];

    [self.view addSubview:bg];
    [NSLayoutConstraint activateConstraints:@[
        [card.centerXAnchor constraintEqualToAnchor:bg.centerXAnchor],
        [card.centerYAnchor constraintEqualToAnchor:bg.centerYAnchor],
        [card.widthAnchor constraintEqualToConstant:315],
        [tLbl.topAnchor constraintEqualToAnchor:card.topAnchor constant:22],
        [tLbl.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [tLbl.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [mLbl.topAnchor constraintEqualToAnchor:tLbl.bottomAnchor constant:12],
        [mLbl.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:18],
        [mLbl.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-18],
        [joinBtn.topAnchor constraintEqualToAnchor:mLbl.bottomAnchor constant:18],
        [joinBtn.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [joinBtn.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [joinBtn.heightAnchor constraintEqualToConstant:46],
        [joinBtn.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-20],
    ]];
    [UIView animateWithDuration:0.25 animations:^{ bg.alpha = 1.0; }];
}
-(void)openHardcodedChannelAction {
    NSURL *u = [NSURL URLWithString:@"https://YOUR_CHANNEL_LINK"];
    if (u) {
        [[UIApplication sharedApplication] openURL:u options:@{} completionHandler:^(BOOL ok) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [self closeJoinChannelGateModal];
            });
        }];
    }
}
-(void)closeJoinChannelGateModal {
    UIView *bg = [self.view viewWithTag:9899];
    if (bg) [UIView animateWithDuration:0.2 animations:^{ bg.alpha = 0; } completion:^(BOOL f){ [bg removeFromSuperview]; }];
}
-(void)showNoticeModalWithTitle:(NSString*)title body:(NSString*)body {
    UIView *bg = [[UIView alloc] initWithFrame:self.view.bounds];
    bg.backgroundColor = [UIColor colorWithWhite:0 alpha:0.78]; bg.alpha = 0; bg.tag = 9888;
    UIView *card = [UIView new]; card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [ZENTheme black12];
    card.layer.cornerRadius = 22; card.layer.borderWidth = 1.4; card.layer.borderColor = ZENRed.CGColor;
    [bg addSubview:card];
    UILabel *tLbl = [UILabel new]; tLbl.translatesAutoresizingMaskIntoConstraints = NO;
    tLbl.text = title; tLbl.font = [UIFont systemFontOfSize:17 weight:UIFontWeightBlack];
    tLbl.textColor = [ZENTheme silverHi]; tLbl.textAlignment = NSTextAlignmentCenter; [card addSubview:tLbl];
    UITextView *tv = [UITextView new]; tv.translatesAutoresizingMaskIntoConstraints = NO;
    tv.backgroundColor = [ZENTheme black08];
    tv.layer.cornerRadius = 14; tv.textColor = [ZENTheme silverHi];
    tv.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightMedium];
    tv.text = body; tv.editable = NO; tv.textContainerInset = UIEdgeInsetsMake(12, 12, 12, 12); [card addSubview:tv];
    UIButton *okBtn = [UIButton buttonWithType:UIButtonTypeSystem]; okBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [okBtn setTitle:@"GOT IT" forState:0]; [okBtn setTitleColor:[ZENTheme black05] forState:0];
    okBtn.titleLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightBlack];
    okBtn.backgroundColor = ZENRed; okBtn.layer.cornerRadius = 14;
    [ZENTheme applySilverPrimaryButton:okBtn radius:14];
    [okBtn addTarget:self action:@selector(closeNoticeModal) forControlEvents:UIControlEventTouchUpInside]; [card addSubview:okBtn];
    [self.view addSubview:bg];
    [NSLayoutConstraint activateConstraints:@[
        [card.centerXAnchor constraintEqualToAnchor:bg.centerXAnchor], [card.centerYAnchor constraintEqualToAnchor:bg.centerYAnchor], [card.widthAnchor constraintEqualToConstant:315],
        [tLbl.topAnchor constraintEqualToAnchor:card.topAnchor constant:20], [tLbl.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16], [tLbl.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [tv.topAnchor constraintEqualToAnchor:tLbl.bottomAnchor constant:14], [tv.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16], [tv.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16], [tv.heightAnchor constraintEqualToConstant:190],
        [okBtn.topAnchor constraintEqualToAnchor:tv.bottomAnchor constant:16], [okBtn.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16], [okBtn.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16], [okBtn.heightAnchor constraintEqualToConstant:44], [okBtn.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-18],
    ]];
    [UIView animateWithDuration:0.25 animations:^{ bg.alpha = 1.0; }];
}
-(void)closeNoticeModal {
    id shown = objc_getAssociatedObject(self, "JesterNoticeShown");
    if ([shown isKindOfClass:NSString.class] && [shown length] > 0) {
        [[NSUserDefaults standardUserDefaults] setObject:shown forKey:@"jester_ack_notice"];
        [[NSUserDefaults standardUserDefaults] synchronize];
    }
    UIView *bg = [self.view viewWithTag:9888];
    if (bg) [UIView animateWithDuration:0.2 animations:^{ bg.alpha = 0; } completion:^(BOOL f){ [bg removeFromSuperview]; }];
}
-(void)clearAllNotificationsTap {
    NSMutableArray *cleared = [[[NSUserDefaults standardUserDefaults] arrayForKey:@"jester_cleared_notifs"] mutableCopy] ?: [NSMutableArray array];
    for (NSDictionary *n in _cfg.notifications) {
        NSString *nid = [NSString stringWithFormat:@"%@", n[@"id"] ?: @""];
        if (nid.length && ![cleared containsObject:nid]) [cleared addObject:nid];
    }
    [[NSUserDefaults standardUserDefaults] setObject:cleared forKey:@"jester_cleared_notifs"];
    [[NSUserDefaults standardUserDefaults] synchronize];
    [[UNUserNotificationCenter currentNotificationCenter] removeAllDeliveredNotifications];
    [[UNUserNotificationCenter currentNotificationCenter] removeAllPendingNotificationRequests];
    [self closeNoticeModal];
}
-(void)openNotificationsModal {
    NSArray *cleared = [[NSUserDefaults standardUserDefaults] arrayForKey:@"jester_cleared_notifs"] ?: @[];
    NSMutableString *txt = [NSMutableString string];
    if (_cfg.notice.length > 0) [txt appendFormat:@"STARTUP NOTICE:\n%@\n\n", _cfg.notice];
    NSInteger shownCnt = 0;
    for (NSDictionary *n in _cfg.notifications) {
        NSString *nid = [NSString stringWithFormat:@"%@", n[@"id"] ?: @""];
        if (nid.length && [cleared containsObject:nid]) continue;
        [txt appendFormat:@"• %@ (%@)\n%@\n\n", n[@"title"] ?: @"JESTER", n[@"time"] ?: @"", n[@"body"] ?: @""];
        shownCnt++;
    }
    if (shownCnt == 0) {
        [txt appendString:@"No notifications yet."];
    }
    [self showNoticeModalWithTitle:@"NOTIFICATIONS" body:txt];
    UIView *bg = [self.view viewWithTag:9888];
    UIView *card = bg.subviews.firstObject;
    if (card && shownCnt > 0) {
        UIButton *clr = [UIButton buttonWithType:UIButtonTypeSystem];
        clr.translatesAutoresizingMaskIntoConstraints = NO;
        [clr setTitle:@"CLEAR" forState:0];
        [clr setTitleColor:[ZENTheme danger] forState:0];
        clr.titleLabel.font = [UIFont systemFontOfSize:11 weight:UIFontWeightBlack];
        [clr addTarget:self action:@selector(clearAllNotificationsTap) forControlEvents:UIControlEventTouchUpInside];
        [card addSubview:clr];
        [NSLayoutConstraint activateConstraints:@[
            [clr.topAnchor constraintEqualToAnchor:card.topAnchor constant:16],
            [clr.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-14],
        ]];
    }
}
-(void)cleanGameCacheTap:(UIButton*)btn {
    BOOL isMax = (btn.tag == 101) ? YES : (btn.tag == 100 ? NO : [self.selectedGameMode isEqualToString:@"FFMAX"]);
    NSString *mode = isMax ? @"FFMAX" : @"FFTH";
    NSString *rel = isMax ? @"com.dts.freefiremax/Documents/contentcache" : @"com.dts.freefireth/Documents/contentcache";
    btn.enabled = NO;
    [_cacheSpin startAnimating];
    _cacheStatusLbl.text = @"Cleaning cache...";
    _cacheStatusLbl.textColor = UIColor.systemYellowColor;

    __weak typeof(self) ws = self;
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
        __strong typeof(ws) sv = ws; if (!sv) return;
        NSString *cachePath = [sv targetPathForSubPath:rel gameMode:mode];
        if (!cachePath.length && ZENScanInProgress) {
            for (int i = 0; i < 20 && ZENScanInProgress; i++) {
                [NSThread sleepForTimeInterval:0.5];
                cachePath = [sv targetPathForSubPath:rel gameMode:mode];
                if (cachePath.length > 0) break;
            }
        }
        BOOL ok = NO;
        if (cachePath.length > 0) {
            if (FFWorseQuerySupported()) {
                FFWorseQueryGrantPath([cachePath stringByDeletingLastPathComponent], NO);
                FFWorseQueryGrantPath(cachePath, NO);
                ok = wq_delete(cachePath, nil);
            }
            if (!ok) {
                ok = [NSFileManager.defaultManager removeItemAtPath:cachePath error:nil];
            }
            if (![NSFileManager.defaultManager fileExistsAtPath:cachePath]) ok = YES;
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            btn.enabled = YES;
            [sv->_cacheSpin stopAnimating];
            if (ok) {
                sv->_cacheStatusLbl.text = @"Cache Cleaned!";
                sv->_cacheStatusLbl.textColor = ZENGreen;
                [sv showPopup:@"CACHE CLEANED"];
            } else {
                sv->_cacheStatusLbl.text = sv.lastTargetError.length ? sv.lastTargetError : @"Game not installed";
                sv->_cacheStatusLbl.textColor = [ZENTheme danger];
            }
        });
    });
}
@end

// ── ZENMaintenanceVC ────────────────────────────────────────────────
@interface ZENMaintenanceVC : UIViewController
@property (nonatomic, copy) NSString *message;
@property (nonatomic, copy) NSString *channelUrl;
@property (nonatomic, copy) void(^onRetrySuccess)(void);
@end

@implementation ZENMaintenanceVC {
    UIActivityIndicatorView *_sp;
    UILabel *_statusMsg;
}
-(UIStatusBarStyle)preferredStatusBarStyle { return UIStatusBarStyleLightContent; }
-(void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [ZENTheme black05];
    ZENAddModernBackground(self.view);
    dispatch_async(dispatch_get_main_queue(), ^{
        ZENAddFallingParticles(self.view);
    });
    
    // Top Wrench Emoji 🔧
    UILabel *iconLbl = [UILabel new];
    iconLbl.translatesAutoresizingMaskIntoConstraints = NO;
    iconLbl.text = @"🔧";
    iconLbl.font = [UIFont systemFontOfSize:46];
    iconLbl.textAlignment = NSTextAlignmentCenter;
    [self.view addSubview:iconLbl];
    
    // Title MAINTENANCE MODE
    UILabel *titleLbl = [UILabel new];
    titleLbl.translatesAutoresizingMaskIntoConstraints = NO;
    titleLbl.text = @"MAINTENANCE MODE";
    titleLbl.font = [UIFont systemFontOfSize:18 weight:UIFontWeightBlack];
    titleLbl.textColor = [ZENTheme silverHi];
    titleLbl.textAlignment = NSTextAlignmentCenter;
    titleLbl.layer.shadowColor = ZENRed.CGColor;
    titleLbl.layer.shadowRadius = 8;
    titleLbl.layer.shadowOpacity = 0.8;
    titleLbl.layer.shadowOffset = CGSizeZero;
    [self.view addSubview:titleLbl];
    
    // Glass Card Message Box (Photo 2 design)
    UIView *card = ZENGlassView(16);
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [ZENTheme black12];
    card.layer.borderColor = [[ZENTheme silver] colorWithAlphaComponent:0.5].CGColor;
    card.layer.borderWidth = 1.0;
    [self.view addSubview:card];
    
    _statusMsg = [UILabel new];
    _statusMsg.translatesAutoresizingMaskIntoConstraints = NO;
    _statusMsg.text = self.message.length ? self.message : @"ipa is on maintenance wait for fix";
    _statusMsg.font = [UIFont systemFontOfSize:14 weight:UIFontWeightMedium];
    _statusMsg.textColor = [ZENTheme silverMid];
    _statusMsg.textAlignment = NSTextAlignmentCenter;
    _statusMsg.numberOfLines = 4;
    [card addSubview:_statusMsg];
    
    // Button 1: Retry (Silver Primary Button)
    UIButton *retryBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    retryBtn.translatesAutoresizingMaskIntoConstraints = NO;
    retryBtn.backgroundColor = ZENRed;
    retryBtn.layer.cornerRadius = 18;
    retryBtn.layer.borderColor = [[ZENTheme silver] colorWithAlphaComponent:0.7].CGColor;
    retryBtn.layer.borderWidth = 1.2;
    [retryBtn setTitle:@"Retry" forState:UIControlStateNormal];
    [retryBtn setTitleColor:[ZENTheme black05] forState:UIControlStateNormal];
    retryBtn.titleLabel.font = [UIFont systemFontOfSize:16 weight:UIFontWeightBold];
    [ZENTheme applySilverPrimaryButton:retryBtn radius:18];
    [retryBtn addTarget:self action:@selector(retryTap) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:retryBtn];
    
    // Button 2: Official Channel (Green Glass Button)
    UIButton *chanBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    chanBtn.translatesAutoresizingMaskIntoConstraints = NO;
    chanBtn.backgroundColor = [ZENTheme glassFillHi];
    chanBtn.layer.cornerRadius = 18;
    chanBtn.layer.borderColor = [[ZENTheme success] colorWithAlphaComponent:0.6].CGColor;
    chanBtn.layer.borderWidth = 1.2;
    [chanBtn setTitle:@"Official Channel" forState:UIControlStateNormal];
    [chanBtn setTitleColor:ZENGray forState:UIControlStateNormal];
    chanBtn.titleLabel.font = [UIFont systemFontOfSize:16 weight:UIFontWeightBold];
    [chanBtn addTarget:self action:@selector(channelTap) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:chanBtn];
    
    _sp = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    _sp.translatesAutoresizingMaskIntoConstraints = NO;
    _sp.color = ZENRed;
    _sp.hidesWhenStopped = YES;
    [self.view addSubview:_sp];
    
    // Footer label ZEN EXTERNAL
    UILabel *foot = [UILabel new];
    foot.translatesAutoresizingMaskIntoConstraints = NO;
    foot.text = @"ZEN";
    foot.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightBold];
    foot.textColor = [ZENTheme silverMute];
    foot.textAlignment = NSTextAlignmentCenter;
    [self.view addSubview:foot];
    
    [NSLayoutConstraint activateConstraints:@[
        [iconLbl.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor constant:-140],
        [iconLbl.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        
        [titleLbl.topAnchor constraintEqualToAnchor:iconLbl.bottomAnchor constant:12],
        [titleLbl.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        
        [card.topAnchor constraintEqualToAnchor:titleLbl.bottomAnchor constant:22],
        [card.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:24],
        [card.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-24],
        
        [_statusMsg.topAnchor constraintEqualToAnchor:card.topAnchor constant:18],
        [_statusMsg.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-18],
        [_statusMsg.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [_statusMsg.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        
        [retryBtn.topAnchor constraintEqualToAnchor:card.bottomAnchor constant:24],
        [retryBtn.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:24],
        [retryBtn.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-24],
        [retryBtn.heightAnchor constraintEqualToConstant:54],
        
        [chanBtn.topAnchor constraintEqualToAnchor:retryBtn.bottomAnchor constant:14],
        [chanBtn.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:24],
        [chanBtn.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-24],
        [chanBtn.heightAnchor constraintEqualToConstant:54],
        
        [_sp.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [_sp.topAnchor constraintEqualToAnchor:chanBtn.bottomAnchor constant:12],
        
        [foot.bottomAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor constant:-16],
        [foot.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
    ]];
}

-(void)retryTap {
    [_sp startAnimating];
    [ZENConfig fetch:^(ZENConfig *c, NSError *e) {
        [self->_sp stopAnimating];
        if (c && !c.maintenance) {
            if (self.onRetrySuccess) self.onRetrySuccess();
        } else {
            if (c.maintMsg.length) self->_statusMsg.text = c.maintMsg;
            CAKeyframeAnimation *shake = [CAKeyframeAnimation animationWithKeyPath:@"position.x"];
            shake.values = @[@(0), @(-10), @(10), @(-6), @(6), @(0)];
            shake.duration = 0.4;
            shake.additive = YES;
            [self.view.layer addAnimation:shake forKey:@"maint_shake"];
        }
    }];
}

-(void)channelTap {
    NSString *urlStr = @"https://t.me/zenpanels";
    NSURL *url = [NSURL URLWithString:urlStr];
    if (url) {
        [[UIApplication sharedApplication] openURL:url options:@{} completionHandler:nil];
    }
}
@end

// ── ZENFilesGateVC (Files Access + ESign/GBox/Filza/3105/WQFiles Scan Gate) ─
static NSDictionary *ZENReadIpaInfoPlist(NSURL *ipaURL) {
    NSFileHandle *fh = [NSFileHandle fileHandleForReadingFromURL:ipaURL error:nil];
    if (!fh) return nil;
    @try {
        unsigned long long fileSize = [fh seekToEndOfFile];
        if (fileSize < 22) return nil;
        NSUInteger tailLen = (NSUInteger)MIN(fileSize, (unsigned long long)65557);
        [fh seekToFileOffset:(fileSize - tailLen)];
        NSData *tail = [fh readDataOfLength:tailLen];
        if (tail.length < 22) return nil;
        const uint8_t *tb = (const uint8_t *)tail.bytes;
        NSInteger eocdIdx = -1;
        for (NSInteger i = (NSInteger)tail.length - 22; i >= 0; i--) {
            if (tb[i] == 0x50 && tb[i+1] == 0x4b && tb[i+2] == 0x05 && tb[i+3] == 0x06) {
                eocdIdx = i;
                break;
            }
        }
        if (eocdIdx < 0) return nil;
        uint32_t cdSize = tb[eocdIdx + 12] | (tb[eocdIdx + 13] << 8) | (tb[eocdIdx + 14] << 16) | (tb[eocdIdx + 15] << 24);
        uint32_t cdOffset = tb[eocdIdx + 16] | (tb[eocdIdx + 17] << 8) | (tb[eocdIdx + 18] << 16) | (tb[eocdIdx + 19] << 24);
        if ((unsigned long long)cdOffset + cdSize > fileSize || cdSize > 16 * 1024 * 1024) return nil;

        [fh seekToFileOffset:cdOffset];
        NSData *cd = [fh readDataOfLength:cdSize];
        if (cd.length < 46) return nil;
        const uint8_t *cb = (const uint8_t *)cd.bytes;
        NSUInteger pos = 0;
        while (pos + 46 <= cd.length) {
            if (cb[pos] != 0x50 || cb[pos+1] != 0x4b || cb[pos+2] != 0x01 || cb[pos+3] != 0x02) break;
            uint16_t compMethod = cb[pos + 10] | (cb[pos + 11] << 8);
            uint32_t compSize = cb[pos + 20] | (cb[pos + 21] << 8) | (cb[pos + 22] << 16) | (cb[pos + 23] << 24);
            uint32_t uncompSize = cb[pos + 24] | (cb[pos + 25] << 8) | (cb[pos + 26] << 16) | (cb[pos + 27] << 24);
            uint16_t nameLen = cb[pos + 28] | (cb[pos + 29] << 8);
            uint16_t extraLen = cb[pos + 30] | (cb[pos + 31] << 8);
            uint16_t commentLen = cb[pos + 32] | (cb[pos + 33] << 8);
            uint32_t locOff = cb[pos + 42] | (cb[pos + 43] << 8) | (cb[pos + 44] << 16) | (cb[pos + 45] << 24);
            if (pos + 46 + nameLen > cd.length) break;
            NSString *entryName = [[NSString alloc] initWithBytes:&cb[pos + 46] length:nameLen encoding:NSUTF8StringEncoding];
            pos += 46 + nameLen + extraLen + commentLen;
            if (!entryName.length) continue;

            NSArray<NSString *> *parts = entryName.pathComponents;
            if (parts.count == 3 &&
                [parts[0].lowercaseString isEqualToString:@"payload"] &&
                [parts[1].lowercaseString hasSuffix:@".app"] &&
                [parts[2].lowercaseString isEqualToString:@"info.plist"] &&
                compSize > 0 && compSize < 2 * 1024 * 1024 && uncompSize < 4 * 1024 * 1024) {
                if ((unsigned long long)locOff + 30 > fileSize) continue;
                [fh seekToFileOffset:locOff];
                NSData *lh = [fh readDataOfLength:30];
                if (lh.length < 30) continue;
                const uint8_t *lb = (const uint8_t *)lh.bytes;
                if (lb[0] != 0x50 || lb[1] != 0x4b || lb[2] != 0x03 || lb[3] != 0x04) continue;
                uint16_t lNameLen = lb[26] | (lb[27] << 8);
                uint16_t lExtraLen = lb[28] | (lb[29] << 8);
                unsigned long long dataOff = (unsigned long long)locOff + 30 + lNameLen + lExtraLen;
                if (dataOff + compSize > fileSize) continue;
                [fh seekToFileOffset:dataOff];
                NSData *compData = [fh readDataOfLength:compSize];
                if (compData.length != compSize) continue;
                NSData *plistData = nil;
                if (compMethod == 0) {
                    plistData = compData;
                } else if (compMethod == 8) {
                    NSMutableData *decomp = [NSMutableData dataWithLength:uncompSize];
                    z_stream strm;
                    memset(&strm, 0, sizeof(strm));
                    strm.next_in = (Bytef *)compData.bytes;
                    strm.avail_in = (uInt)compData.length;
                    strm.next_out = (Bytef *)decomp.mutableBytes;
                    strm.avail_out = (uInt)uncompSize;
                    if (inflateInit2(&strm, -MAX_WBITS) == Z_OK) {
                        int ret = inflate(&strm, Z_FINISH);
                        inflateEnd(&strm);
                        if (ret == Z_STREAM_END || ret == Z_OK) plistData = decomp;
                    }
                }
                if (plistData.length > 0) {
                    id obj = [NSPropertyListSerialization propertyListWithData:plistData options:NSPropertyListImmutable format:NULL error:nil];
                    if ([obj isKindOfClass:NSDictionary.class]) return (NSDictionary *)obj;
                }
            }
        }
    } @catch (NSException *e) {
    } @finally {
        [fh closeFile];
    }
    return nil;
}

@interface ZENFilesGateVC : UIViewController <UIDocumentPickerDelegate>
@property (nonatomic, copy) void (^onVerified)(void);
@end

@implementation ZENFilesGateVC {
    UIView *_card;
    UILabel *_titleLbl;
    UILabel *_subLbl;
    UITextView *_listView;
    UIButton *_mainBtn;
    UIButton *_changeBtn;
    BOOL _hasScannedOnce;
    BOOL _askedAllowPopup;
}

-(UIStatusBarStyle)preferredStatusBarStyle { return UIStatusBarStyleLightContent; }

-(void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [ZENTheme black05];
    ZENAddModernBackground(self.view);
    ZENAddFallingParticles(self.view);
    [self buildGateUI];
    if ([self resolvedBookmarkedFolder]) {
        _askedAllowPopup = YES;
        [self trySavedBookmarkScan];
    }
}

-(void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    if (!_askedAllowPopup) {
        _askedAllowPopup = YES;
        [self showAllowFilesAlert];
    }
}

-(void)showAllowFilesAlert {
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"\"ZEN PROXY\" Would Like to Access Your Files"
                                                                message:@"Select \"On My iPhone\" (or ESign folder) to scan Filza, 3105, WQ Files & other Externals."
                                                         preferredStyle:UIAlertControllerStyleAlert];
    __weak typeof(self) ws = self;
    [ac addAction:[UIAlertAction actionWithTitle:@"Don't Allow" style:UIAlertActionStyleCancel handler:^(UIAlertAction *a) {
        __strong typeof(ws) ss = ws; if (!ss) return;
        ss->_titleLbl.text = @"FILE ACCESS DENIED";
        ss->_titleLbl.textColor = [ZENTheme danger];
        ss->_subLbl.text = @"Tap Allow File Access below and select \"On My iPhone\".";
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"Allow" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
        __strong typeof(ws) ss = ws; if (!ss) return;
        [ss openFolderPicker];
    }]];
    [self presentViewController:ac animated:YES completion:nil];
}

-(void)buildGateUI {
    _card = ZENGlassView(20);
    _card.translatesAutoresizingMaskIntoConstraints = NO;
    _card.backgroundColor = [ZENTheme black12];
    _card.layer.borderColor = [[ZENTheme silver] colorWithAlphaComponent:0.55].CGColor;
    _card.layer.borderWidth = 1.0;
    [self.view addSubview:_card];

    UILabel *brand = [UILabel new];
    brand.translatesAutoresizingMaskIntoConstraints = NO;
    brand.text = @"JESTER SECURITY GATE";
    brand.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightBold];
    brand.textColor = [ZENRed colorWithAlphaComponent:0.95];
    brand.textAlignment = NSTextAlignmentCenter;
    [_card addSubview:brand];

    _titleLbl = [UILabel new];
    _titleLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _titleLbl.text = @"FILE ACCESS REQUIRED";
    _titleLbl.font = [UIFont systemFontOfSize:19 weight:UIFontWeightHeavy];
    _titleLbl.textColor = [ZENTheme silverHi];
    _titleLbl.textAlignment = NSTextAlignmentCenter;
    _titleLbl.numberOfLines = 0;
    [_card addSubview:_titleLbl];

    _subLbl = [UILabel new];
    _subLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _subLbl.text = @"Tap Allow File Access to automatically scan ESign, GBox, Filza, 3105 & WQFiles.";
    _subLbl.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightMedium];
    _subLbl.textColor = [ZENTheme silverMid];
    _subLbl.textAlignment = NSTextAlignmentCenter;
    _subLbl.numberOfLines = 0;
    [_card addSubview:_subLbl];

    _listView = [UITextView new];
    _listView.translatesAutoresizingMaskIntoConstraints = NO;
    _listView.backgroundColor = [ZENTheme black08];
    _listView.layer.cornerRadius = 10;
    _listView.layer.borderWidth = 0.7;
    _listView.layer.borderColor = ZENBorder.CGColor;
    _listView.font = [UIFont monospacedSystemFontOfSize:11.5 weight:UIFontWeightRegular];
    _listView.textColor = [ZENTheme silverMid];
    _listView.editable = NO;
    _listView.selectable = NO;
    _listView.hidden = YES;
    [_card addSubview:_listView];

    _mainBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    _mainBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [_mainBtn setTitle:@"ALLOW FILE ACCESS" forState:UIControlStateNormal];
    [_mainBtn setTitleColor:[ZENTheme black05] forState:UIControlStateNormal];
    _mainBtn.titleLabel.font = [UIFont systemFontOfSize:14 weight:UIFontWeightBold];
    _mainBtn.backgroundColor = ZENRed;
    _mainBtn.layer.cornerRadius = 12;
    [ZENTheme applySilverPrimaryButton:_mainBtn radius:12];
    [_mainBtn addTarget:self action:@selector(mainBtnTap) forControlEvents:UIControlEventTouchUpInside];
    [_card addSubview:_mainBtn];

    _changeBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    _changeBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [_changeBtn setTitle:@"CHANGE FOLDER" forState:UIControlStateNormal];
    [_changeBtn setTitleColor:[ZENTheme silverHi] forState:UIControlStateNormal];
    _changeBtn.titleLabel.font = [UIFont systemFontOfSize:12 weight:UIFontWeightSemibold];
    _changeBtn.hidden = YES;
    [_changeBtn addTarget:self action:@selector(openFolderPicker) forControlEvents:UIControlEventTouchUpInside];
    [_card addSubview:_changeBtn];

    [NSLayoutConstraint activateConstraints:@[
        [_card.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor],
        [_card.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:22],
        [_card.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-22],

        [brand.topAnchor constraintEqualToAnchor:_card.topAnchor constant:20],
        [brand.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:16],
        [brand.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-16],

        [_titleLbl.topAnchor constraintEqualToAnchor:brand.bottomAnchor constant:8],
        [_titleLbl.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:16],
        [_titleLbl.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-16],

        [_subLbl.topAnchor constraintEqualToAnchor:_titleLbl.bottomAnchor constant:8],
        [_subLbl.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:16],
        [_subLbl.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-16],

        [_listView.topAnchor constraintEqualToAnchor:_subLbl.bottomAnchor constant:12],
        [_listView.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:16],
        [_listView.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-16],
        [_listView.heightAnchor constraintEqualToConstant:130],

        [_mainBtn.topAnchor constraintEqualToAnchor:_listView.bottomAnchor constant:14],
        [_mainBtn.leadingAnchor constraintEqualToAnchor:_card.leadingAnchor constant:16],
        [_mainBtn.trailingAnchor constraintEqualToAnchor:_card.trailingAnchor constant:-16],
        [_mainBtn.heightAnchor constraintEqualToConstant:46],

        [_changeBtn.topAnchor constraintEqualToAnchor:_mainBtn.bottomAnchor constant:8],
        [_changeBtn.centerXAnchor constraintEqualToAnchor:_card.centerXAnchor],
        [_changeBtn.bottomAnchor constraintEqualToAnchor:_card.bottomAnchor constant:-16]
    ]];
}

-(NSURL *)resolvedBookmarkedFolder {
    NSData *bm = [[NSUserDefaults standardUserDefaults] objectForKey:@"ZENFilesRootBookmark"];
    if (!bm.length) return nil;
    BOOL stale = NO;
    NSURL *url = [NSURL URLByResolvingBookmarkData:bm options:0 relativeToURL:nil bookmarkDataIsStale:&stale error:nil];
    if (stale && url) {
        NSData *fresh = [url bookmarkDataWithOptions:0 includingResourceValuesForKeys:nil relativeToURL:nil error:nil];
        if (fresh) [[NSUserDefaults standardUserDefaults] setObject:fresh forKey:@"ZENFilesRootBookmark"];
    }
    return url;
}

-(void)trySavedBookmarkScan {
    NSURL *url = [self resolvedBookmarkedFolder];
    if (url) {
        [self scanFolderURL:url];
    }
}

-(void)mainBtnTap {
    NSURL *url = [self resolvedBookmarkedFolder];
    if (url) {
        [self scanFolderURL:url];
    } else {
        [self openFolderPicker];
    }
}

-(void)scanDirectoryTree:(NSURL *)rootURL labelPrefix:(NSString *)prefix intoHits:(NSMutableArray<NSString *> *)hits {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSArray<NSString *> *badTokens = @[@"filza", @"3105", @"wqfiles", @"wq_files", @"wq files", @"wq file", @"external"];
    NSDirectoryEnumerator<NSURL *> *en = [fm enumeratorAtURL:rootURL
                                  includingPropertiesForKeys:@[NSURLIsDirectoryKey]
                                                     options:NSDirectoryEnumerationSkipsPackageDescendants
                                                errorHandler:^BOOL(NSURL *u, NSError *err) { return YES; }];
    NSUInteger scanned = 0;
    for (NSURL *itemURL in en) {
        if (++scanned > 6000 || hits.count >= 50) break;
        NSString *rel = itemURL.path;
        if (rootURL.path.length > 0 && [rel hasPrefix:rootURL.path]) {
            rel = [rel substringFromIndex:rootURL.path.length];
            if ([rel hasPrefix:@"/"]) rel = [rel substringFromIndex:1];
        }
        if (!rel.length) continue;
        NSString *displayRel = prefix.length ? [NSString stringWithFormat:@"%@/%@", prefix, rel] : rel;
        NSString *nameLow = itemURL.lastPathComponent.lowercaseString;
        if (([nameLow containsString:@"zen external"] || [nameLow containsString:@"jester external"]) || [nameLow containsString:@"zen_external"] || [nameLow containsString:@"zeninjector"]) {
            continue;
        }
        NSNumber *isDirNum = nil;
        [itemURL getResourceValue:&isDirNum forKey:NSURLIsDirectoryKey error:nil];
        BOOL isDir = isDirNum.boolValue;

        BOOL matchedByName = NO;
        for (NSString *tok in badTokens) {
            if ([nameLow containsString:tok]) {
                NSString *line = [NSString stringWithFormat:@"• [%@] %@", tok.uppercaseString, displayRel];
                if (![hits containsObject:line]) [hits addObject:line];
                if (isDir) [en skipDescendants];
                matchedByName = YES;
                break;
            }
        }
        if (matchedByName) continue;

        if (!isDir && [nameLow hasSuffix:@".ipa"]) {
            NSDictionary *info = ZENReadIpaInfoPlist(itemURL);
            NSString *bid = [info[@"CFBundleIdentifier"] isKindOfClass:NSString.class] ? info[@"CFBundleIdentifier"] : @"";
            NSString *bName = [info[@"CFBundleDisplayName"] isKindOfClass:NSString.class] ? info[@"CFBundleDisplayName"] :
                              ([info[@"CFBundleName"] isKindOfClass:NSString.class] ? info[@"CFBundleName"] : @"");
            NSString *bidLow = bid.lowercaseString;
            NSString *bNameLow = bName.lowercaseString;
            if (([bNameLow containsString:@"zen external"] || [bNameLow containsString:@"jester external"]) || [bNameLow containsString:@"zeninjector"]) {
                continue;
            }
            BOOL badPkg = NO;
            if ([bidLow isEqualToString:@"cz.kolbi.wqfiles"] ||
                [bidLow isEqualToString:@"com.apple.mobile.mobilehousearrest"] ||
                [bidLow hasPrefix:@"com.apple."]) {
                badPkg = YES;
            }
            if (!badPkg) {
                for (NSString *tok in badTokens) {
                    if ([bidLow containsString:tok] || [bNameLow containsString:tok]) { badPkg = YES; break; }
                }
            }
            if (badPkg) {
                NSString *line = [NSString stringWithFormat:@"• [PKG: %@] %@", bid.length ? bid : bName, displayRel];
                if (![hits containsObject:line]) [hits addObject:line];
            }
        }
    }
}

-(void)runAutoScan {
    _hasScannedOnce = YES;
    _titleLbl.text = @"SCANNING DEVICE...";
    _titleLbl.textColor = [ZENTheme silverHi];
    _subLbl.text = @"Auto-scanning Filza, 3105, WQFiles, ESign & GBox...";
    _mainBtn.enabled = NO;

    // 1. Check WQ File Manager URL scheme on main thread
    NSMutableArray<NSString *> *schemeHits = [NSMutableArray array];
    NSURL *wqUrl = [NSURL URLWithString:@"wqfiles://"];
    if (wqUrl && [[UIApplication sharedApplication] canOpenURL:wqUrl]) {
        [schemeHits addObject:@"• [APP] cz.kolbi.wqfiles (WQ Files)"];
    }

    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
        NSMutableArray<NSString *> *hits = [NSMutableArray arrayWithArray:schemeHits];
        NSString *selfBid = (NSBundle.mainBundle.bundleIdentifier ?: @"").lowercaseString;
        NSMutableArray<NSString *> *containers = [NSMutableArray array];

        NSArray<NSString *> *lsList = wq_ls_container_paths(nil);
        if (lsList.count < 2) {
            wq_load_display_names();
            lsList = wq_ls_container_paths(nil);
        }
        if (lsList.count > 0) [containers addObjectsFromArray:lsList];

        // Fallback: enumerate /private/var/mobile/Containers/Data/Application directly if LS list is empty
        if (containers.count < 2) {
            NSString *appsRoot = @"/private/var/mobile/Containers/Data/Application";
            if (FFWorseQueryGrantPath(appsRoot, NO) >= 0) {
                NSArray<NSString *> *uuids = [NSFileManager.defaultManager contentsOfDirectoryAtPath:appsRoot error:nil];
                for (NSString *u in uuids ?: @[]) {
                    if (u.length >= 16) {
                        [containers addObject:[appsRoot stringByAppendingPathComponent:u]];
                    }
                }
            }
        }

        BOOL scannedAnyContainer = NO;
        for (NSString *cPath in containers) {
            NSString *bid = wq_bundle_id_for_container(cPath) ?: @"";
            if (!bid.length && FFWorseQueryGrantPath(cPath, NO) >= 0) {
                NSString *metaPath = [cPath stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
                NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:metaPath];
                if ([meta[@"MCMMetadataIdentifier"] isKindOfClass:NSString.class]) {
                    bid = meta[@"MCMMetadataIdentifier"];
                }
            }
            NSString *bidLow = bid.lowercaseString;
            if (!bidLow.length || [bidLow isEqualToString:selfBid]) continue;
            scannedAnyContainer = YES;
            if ([bidLow containsString:@"zen"] && [bidLow containsString:@"external"]) continue;

            if ([bidLow isEqualToString:@"cz.kolbi.wqfiles"] || [bidLow containsString:@"wqfiles"]) {
                NSString *line = [NSString stringWithFormat:@"• [APP] %@", bid];
                if (![hits containsObject:line]) [hits addObject:line];
                continue;
            }
            if ([bidLow containsString:@"esign"] || [bidLow containsString:@"gbox"] ||
                [bidLow containsString:@"scarlet"] || [bidLow containsString:@"feather"] ||
                [bidLow containsString:@"ksign"] || [bidLow containsString:@"documentsapp"] ||
                [bidLow containsString:@"fileprovider"]) {
                FFWorseQueryGrantPath(cPath, NO);
                NSString *docs = [cPath stringByAppendingPathComponent:@"Documents"];
                if (FFWorseQueryGrantPath(docs, NO) >= 0) {
                    NSString *tag = [bidLow containsString:@"esign"] ? @"ESign" :
                                    ([bidLow containsString:@"gbox"] ? @"GBox" : bid);
                    [self scanDirectoryTree:[NSURL fileURLWithPath:docs] labelPrefix:tag intoHits:hits];
                }
                NSString *fp = [cPath stringByAppendingPathComponent:@"File Provider Storage"];
                if (FFWorseQueryGrantPath(fp, NO) >= 0) {
                    [self scanDirectoryTree:[NSURL fileURLWithPath:fp] labelPrefix:@"OnMyiPhone" intoHits:hits];
                }
            }
        }

        // Also scan AppGroup File Provider Storage ("On My iPhone" in Files app)
        NSString *agRoot = @"/private/var/mobile/Containers/Shared/AppGroup";
        if (FFWorseQueryGrantPath(agRoot, NO) >= 0) {
            NSArray<NSString *> *agUUIDs = [NSFileManager.defaultManager contentsOfDirectoryAtPath:agRoot error:nil];
            for (NSString *u in agUUIDs ?: @[]) {
                if (u.length < 16) continue;
                NSString *fp = [[agRoot stringByAppendingPathComponent:u] stringByAppendingPathComponent:@"File Provider Storage"];
                if (FFWorseQueryGrantPath(fp, NO) >= 0) {
                    scannedAnyContainer = YES;
                    [self scanDirectoryTree:[NSURL fileURLWithPath:fp] labelPrefix:@"Files" intoHits:hits];
                }
            }
        }

        dispatch_async(dispatch_get_main_queue(), ^{
            self->_mainBtn.enabled = YES;
            if (hits.count > 0) {
                self->_titleLbl.text = @"DELETE TO CONTINUE";
                self->_titleLbl.textColor = [ZENTheme danger];
                self->_subLbl.text = @"Restricted apps / IPAs detected. Delete them and tap Scan Again.";
                self->_listView.hidden = NO;
                self->_listView.text = [hits componentsJoinedByString:@"\n"];
                [self->_mainBtn setTitle:@"SCAN AGAIN" forState:UIControlStateNormal];
                self->_changeBtn.hidden = YES;
            } else if (!scannedAnyContainer) {
                // worse_query couldn't inspect containers on this device — fall back to Files folder picker instead of silently passing!
                self->_titleLbl.text = @"FILES ACCESS REQUIRED";
                self->_titleLbl.textColor = [ZENTheme warning];
                self->_subLbl.text = @"Auto-scan needs Files access on this iOS. Select \"On My iPhone\" to scan.";
                self->_listView.hidden = YES;
                [self->_mainBtn setTitle:@"SELECT ON MY IPHONE" forState:UIControlStateNormal];
                [self openFolderPicker];
            } else {
                self->_titleLbl.text = @"ENVIRONMENT CLEAN";
                self->_titleLbl.textColor = ZENGreen;
                self->_subLbl.text = @"No restricted apps or IPAs found.";
                self->_listView.hidden = YES;
                self->_changeBtn.hidden = YES;
                [self->_mainBtn setTitle:@"CONTINUING..." forState:UIControlStateNormal];
                self->_mainBtn.backgroundColor = ZENGreen;
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.45 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    if (self.onVerified) self.onVerified();
                });
            }
        });
    });
}

-(void)openFolderPicker {
    UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[UTTypeFolder]];
    picker.delegate = self;
    picker.allowsMultipleSelection = NO;
    [self presentViewController:picker animated:YES completion:nil];
}

-(void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    NSURL *url = urls.firstObject;
    if (!url) return;
    NSData *bm = [url bookmarkDataWithOptions:0 includingResourceValuesForKeys:nil relativeToURL:nil error:nil];
    if (bm) {
        [[NSUserDefaults standardUserDefaults] setObject:bm forKey:@"ZENFilesRootBookmark"];
    }
    [self scanFolderURL:url];
}

-(void)scanFolderURL:(NSURL *)rootURL {
    _hasScannedOnce = YES;
    _titleLbl.text = @"SCANNING FILES...";
    _titleLbl.textColor = [ZENTheme silverHi];
    _subLbl.text = @"Scanning On My iPhone, ESign, GBox, DocumentsApp & cz.kolbi.wqfiles...";
    _mainBtn.enabled = NO;

    NSMutableArray<NSString *> *schemeHits = [NSMutableArray array];
    NSURL *wqUrl = [NSURL URLWithString:@"wqfiles://"];
    if (wqUrl && [[UIApplication sharedApplication] canOpenURL:wqUrl]) {
        [schemeHits addObject:@"• [APP] cz.kolbi.wqfiles (WQ Files)"];
    }

    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
        NSMutableArray<NSString *> *hits = [NSMutableArray arrayWithArray:schemeHits];

        // 1. Scan the user-selected Files folder ("On My iPhone" / ESign / GBox)
        BOOL scoped = [rootURL startAccessingSecurityScopedResource];
        [self scanDirectoryTree:rootURL labelPrefix:nil intoHits:hits];
        if (scoped) [rootURL stopAccessingSecurityScopedResource];

        // 2. Also scan installed cz.kolbi.wqfiles + ESign/GBox/DocumentsApp via worse_query if supported
        if (FFWorseQuerySupported() && FFWorseQueryPrepare()) {
            NSString *selfBid = (NSBundle.mainBundle.bundleIdentifier ?: @"").lowercaseString;
            NSArray<NSString *> *containers = wq_ls_container_paths(nil);
            if (containers.count < 2) {
                wq_load_display_names();
                containers = wq_ls_container_paths(nil);
            }
            for (NSString *cPath in containers ?: @[]) {
                NSString *bid = wq_bundle_id_for_container(cPath) ?: @"";
                NSString *bidLow = bid.lowercaseString;
                if (!bidLow.length || [bidLow isEqualToString:selfBid]) continue;
                if ([bidLow isEqualToString:@"cz.kolbi.wqfiles"] || [bidLow containsString:@"wqfiles"]) {
                    NSString *line = [NSString stringWithFormat:@"• [APP] %@", bid];
                    if (![hits containsObject:line]) [hits addObject:line];
                    continue;
                }
                if ([bidLow containsString:@"esign"] || [bidLow containsString:@"gbox"] ||
                    [bidLow containsString:@"documentsapp"] || [bidLow containsString:@"fileprovider"]) {
                    FFWorseQueryGrantPath(cPath, NO);
                    NSString *docs = [cPath stringByAppendingPathComponent:@"Documents"];
                    if (FFWorseQueryGrantPath(docs, NO) >= 0) {
                        [self scanDirectoryTree:[NSURL fileURLWithPath:docs] labelPrefix:bid intoHits:hits];
                    }
                }
            }
        }

        dispatch_async(dispatch_get_main_queue(), ^{
            self->_mainBtn.enabled = YES;
            if (hits.count > 0) {
                self->_titleLbl.text = @"DELETE TO CONTINUE";
                self->_titleLbl.textColor = [ZENTheme danger];
                self->_subLbl.text = @"Restricted IPAs / apps detected. Delete them and tap Scan Again.";
                self->_listView.hidden = NO;
                self->_listView.text = [hits componentsJoinedByString:@"\n"];
                [self->_mainBtn setTitle:@"SCAN AGAIN" forState:UIControlStateNormal];
                self->_changeBtn.hidden = NO;
            } else {
                self->_titleLbl.text = @"ENVIRONMENT CLEAN";
                self->_titleLbl.textColor = ZENGreen;
                self->_subLbl.text = @"No restricted IPAs or cz.kolbi.wqfiles found.";
                self->_listView.hidden = YES;
                self->_changeBtn.hidden = YES;
                [self->_mainBtn setTitle:@"CONTINUING..." forState:UIControlStateNormal];
                self->_mainBtn.backgroundColor = ZENGreen;
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.45 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    if (self.onVerified) self.onVerified();
                });
            }
        });
    });
}
@end

// ── ZENInjectorVC ─────────────────────────────────────────────────
@interface ZENInjectorVC ()
@property (nonatomic, strong) UIView *zenLoader;
@property (nonatomic, strong) UILabel *zenLoaderStatus;
@property (nonatomic, strong) CAShapeLayer *zenLoaderRing;
@property (nonatomic, strong) ZENUpdateVC *zenUpdateVC;
@end

@implementation ZENInjectorVC
-(UIStatusBarStyle)preferredStatusBarStyle{return UIStatusBarStyleLightContent;}
-(UIViewController*)childViewControllerForStatusBarStyle{return self.childViewControllers.lastObject;}
-(void)viewDidLoad{
    [super viewDidLoad];
    self.view.frame=UIScreen.mainScreen.bounds;
    self.view.backgroundColor=[ZENTheme black05];
    [[UNUserNotificationCenter currentNotificationCenter] requestAuthorizationWithOptions:(UNAuthorizationOptionAlert|UNAuthorizationOptionSound|UNAuthorizationOptionBadge) completionHandler:^(BOOL g, NSError *e){}];
    // Clean restart guarantee: restore leftover patch backups at launch, before the
    // user can even reach the main app, so game files start pristine.
    ZENBeginBootRestoreCleanup();
    [self showLoadingScreen];
}
-(void)zenSetLoaderStatus:(NSString*)text {
    UILabel *lbl = self.zenLoaderStatus;
    if (!lbl || !text.length) return;
    if ([lbl.text isEqualToString:text]) return;
    lbl.text = text;
}

-(void)zenHideLoaderWithCompletion:(void(^)(void))completion {
    UIView *loader = self.zenLoader;
    self.zenLoader = nil;
    self.zenLoaderStatus = nil;
    self.zenLoaderRing = nil;
    if (!loader) { if (completion) completion(); return; }
    [UIView animateWithDuration:0.38 delay:0 options:UIViewAnimationOptionCurveEaseInOut animations:^{
        loader.alpha = 0.0;
        loader.transform = CGAffineTransformMakeScale(1.03, 1.03);
    } completion:^(BOOL finished) {
        [loader removeFromSuperview];
        if (completion) completion();
    }];
}

-(void)zenPresentUpdate:(ZENUpdateInfo*)update {
    [self zenSetLoaderStatus:@"Update available"];
    ZENUpdateVC *vc = [[ZENUpdateVC alloc] initWithUpdate:update currentVersion:[ZENUpdateManager localVersion]];
    self.zenUpdateVC = vc;
    [self addChildViewController:vc];
    vc.view.frame = self.view.bounds;
    vc.view.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    vc.view.alpha = 0.0;
    [self.view addSubview:vc.view];
    [vc didMoveToParentViewController:self];
    __weak typeof(self) ws = self;
    vc.onContinue = ^{
        __strong typeof(ws) sv = ws; if (!sv) return;
        ZENUpdateVC *uv = sv.zenUpdateVC;
        sv.zenUpdateVC = nil;
        [UIView animateWithDuration:0.25 animations:^{
            uv.view.alpha = 0.0;
        } completion:^(BOOL f) {
            [uv willMoveToParentViewController:nil];
            [uv.view removeFromSuperview];
            [uv removeFromParentViewController];
            [sv zenContinueStartupAfterUpdate];
        }];
    };
    [UIView animateWithDuration:0.28 animations:^{ vc.view.alpha = 1.0; }];
}

-(void)zenContinueStartupAfterUpdate {
    [self zenSetLoaderStatus:@"Loading content"];
    __weak typeof(self) ws = self;
    [ZENConfig fetch:^(ZENConfig *c, NSError *e) {
        __strong typeof(ws) sv = ws; if (!sv) return;
        if (c) ZENSyncRemoteMedia(c);
        if (c && c.deviceBanned) {
            [sv showBlockingGateWithTitle:@"DEVICE BANNED" message:@"This device has been permanently banned by Admin." canRetry:NO];
            [sv zenHideLoaderWithCompletion:nil];
            return;
        }
        if (c && c.maintenance) {
            NSString *msg = c.maintMsg;
            NSString *chan = c.officialChannel;
            [sv zenHideLoaderWithCompletion:^{ [sv showMaintenanceWithMessage:msg channel:chan]; }];
            return;
        }
        NSString *savedKey = [[NSUserDefaults standardUserDefaults] stringForKey:kSavedKey];
        if (savedKey.length) {
            [sv zenSetLoaderStatus:@"Verifying license"];
            [sv verifySavedKeyDuringLoading:^(BOOL valid) {
                __strong typeof(ws) sv2 = ws; if (!sv2) return;
                if (valid) {
                    [sv2 zenSetLoaderStatus:@"Access Granted"];
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(320 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
                        [sv2 zenHideLoaderWithCompletion:^{ [sv2 showMain]; }];
                    });
                } else {
                    [sv2 zenHideLoaderWithCompletion:^{ [sv2 showAuthAnimated]; }];
                }
            }];
        } else {
            [sv zenHideLoaderWithCompletion:^{ [sv showAuthAnimated]; }];
        }
    }];
}

-(void)showLoadingScreen{
    // Clean any previous loader / update overlay (e.g. retry after a gate).
    if (self.zenUpdateVC) {
        [self.zenUpdateVC willMoveToParentViewController:nil];
        [self.zenUpdateVC.view removeFromSuperview];
        [self.zenUpdateVC removeFromParentViewController];
        self.zenUpdateVC = nil;
    }
    [self.zenLoader removeFromSuperview];
    self.zenLoader = nil;
    self.zenLoaderStatus = nil;

    UIView *loader = [[UIView alloc] initWithFrame:self.view.bounds];
    loader.backgroundColor = [ZENTheme black05];
    loader.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [self.view addSubview:loader];
    self.zenLoader = loader;

    CGFloat ringSize = 132.0;
    UIView *ringHolder = [UIView new];
    ringHolder.translatesAutoresizingMaskIntoConstraints = NO;
    ringHolder.userInteractionEnabled = NO;
    ringHolder.layer.shadowColor = [ZENTheme silver].CGColor;
    ringHolder.layer.shadowRadius = 16.0;
    ringHolder.layer.shadowOpacity = 0.22;
    ringHolder.layer.shadowOffset = CGSizeZero;
    [loader addSubview:ringHolder];

    CAShapeLayer *track = [CAShapeLayer layer];
    track.frame = CGRectMake(0, 0, ringSize, ringSize);
    track.path = [UIBezierPath bezierPathWithOvalInRect:CGRectInset(track.bounds, 2.0, 2.0)].CGPath;
    track.fillColor = UIColor.clearColor.CGColor;
    track.strokeColor = [[ZENTheme silver] colorWithAlphaComponent:0.14].CGColor;
    track.lineWidth = 2.0;
    [ringHolder.layer addSublayer:track];

    CAShapeLayer *arc = [CAShapeLayer layer];
    arc.frame = track.frame;
    arc.path = track.path;
    arc.fillColor = UIColor.clearColor.CGColor;
    arc.strokeColor = [ZENTheme silverHi].CGColor;
    arc.lineWidth = 2.6;
    arc.lineCap = kCALineCapRound;
    arc.strokeStart = 0.0;
    arc.strokeEnd = 0.28;
    [ringHolder.layer addSublayer:arc];
    self.zenLoaderRing = arc;

    CABasicAnimation *spin = [CABasicAnimation animationWithKeyPath:@"transform.rotation.z"];
    spin.fromValue = @0.0;
    spin.toValue = @(M_PI * 2.0);
    spin.duration = 1.05;
    spin.repeatCount = HUGE_VALF;
    spin.timingFunction = [CAMediaTimingFunction functionWithName:kCAMediaTimingFunctionLinear];
    [arc addAnimation:spin forKey:@"zenLoaderSpin"];

    UIImageView *logo = [UIImageView new];
    logo.translatesAutoresizingMaskIntoConstraints = NO;
    logo.image = ZENLogoImage();
    logo.contentMode = UIViewContentModeScaleAspectFill;
    logo.clipsToBounds = YES;
    logo.layer.cornerRadius = 21.0;
    logo.layer.borderWidth = 1.0;
    logo.layer.borderColor = [ZENTheme hairlineStrong].CGColor;
    [ringHolder addSubview:logo];

    UILabel *status = [UILabel new];
    status.translatesAutoresizingMaskIntoConstraints = NO;
    status.text = @"Checking for updates";
    status.font = [UIFont systemFontOfSize:11.5 weight:UIFontWeightSemibold];
    status.textColor = [ZENTheme silverMid];
    status.textAlignment = NSTextAlignmentCenter;
    status.numberOfLines = 1;
    status.adjustsFontSizeToFitWidth = YES;
    status.minimumScaleFactor = 0.8;
    [loader addSubview:status];
    self.zenLoaderStatus = status;

    [NSLayoutConstraint activateConstraints:@[
        [ringHolder.centerXAnchor constraintEqualToAnchor:loader.centerXAnchor],
        [ringHolder.centerYAnchor constraintEqualToAnchor:loader.centerYAnchor constant:-14],
        [ringHolder.widthAnchor constraintEqualToConstant:ringSize],
        [ringHolder.heightAnchor constraintEqualToConstant:ringSize],
        [logo.centerXAnchor constraintEqualToAnchor:ringHolder.centerXAnchor],
        [logo.centerYAnchor constraintEqualToAnchor:ringHolder.centerYAnchor],
        [logo.widthAnchor constraintEqualToConstant:78],
        [logo.heightAnchor constraintEqualToConstant:78],
        [status.topAnchor constraintEqualToAnchor:ringHolder.bottomAnchor constant:26],
        [status.leadingAnchor constraintEqualToAnchor:loader.leadingAnchor constant:32],
        [status.trailingAnchor constraintEqualToAnchor:loader.trailingAnchor constant:-32],
    ]];

    loader.alpha = 0.0;
    [UIView animateWithDuration:0.22 animations:^{ loader.alpha = 1.0; }];

    __weak typeof(self) ws = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(320 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
        __strong typeof(ws) sv = ws;
        if (!sv || sv.zenLoader != loader) return;
        if (!ZENAntiCrackCheck()) {
            [sv showBlockingGateWithTitle:@"SECURITY ALERT" message:@"Debugger or hooking framework detected.\nRemove tweaks/debugger and reopen ZEN PROXY." canRetry:NO];
            [sv zenHideLoaderWithCompletion:nil];
            return;
        }
        if (ZENIsVPNOrProxyActive()) {
            [sv showBlockingGateWithTitle:@"VPN / PROXY DETECTED" message:@"Please turn off your VPN or Proxy and tap Retry." canRetry:YES];
            [sv zenHideLoaderWithCompletion:nil];
            return;
        }
        dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
            if (ZENEnsureBlobSwapAccess()) {
                ZENFindContainerForMode(@"com.dts.freefireth", @"FFTH", nil);
                ZENFindContainerForMode(@"com.dts.freefiremax", @"FFMAX", nil);
            }
        });

        // Real app-update check (update.json manifest + GitHub Releases + live config
        // version) before any content is fetched or the main app is shown.
        [sv zenSetLoaderStatus:@"Checking for updates"];
        [ZENUpdateManager checkForUpdateWithHWID:ZENGetHWID() completion:^(ZENUpdateInfo *update, NSError *error) {
            __strong typeof(ws) sv2 = ws;
            if (!sv2 || sv2.zenLoader != loader) return;
            if (update && [ZENUpdateManager isVersion:update.version newerThan:[ZENUpdateManager localVersion]]) {
                [sv2 zenPresentUpdate:update];
                return;
            }
            [sv2 zenContinueStartupAfterUpdate];
        }];
    });
}

-(void)verifySavedKeyDuringLoading:(void (^)(BOOL valid))completion {
    NSString *key = [[NSUserDefaults standardUserDefaults] stringForKey:kSavedKey];
    if (!key.length) { if (completion) completion(NO); return; }

    NSString *hwid = ZENGetHWID();
    NSString *mdlEnc = [ZENDeviceModelName() stringByAddingPercentEncodingWithAllowedCharacters:NSCharacterSet.URLQueryAllowedCharacterSet] ?: @"iPhone";
    NSString *iosEnc = [[UIDevice currentDevice].systemVersion stringByAddingPercentEncodingWithAllowedCharacters:NSCharacterSet.URLQueryAllowedCharacterSet] ?: @"";
    NSString *url = [NSString stringWithFormat:@"%@/verify?key=%@&device=%@&model=%@&ios=%@", kServerBase,
        [key stringByAddingPercentEncodingWithAllowedCharacters:NSCharacterSet.URLQueryAllowedCharacterSet], hwid, mdlEnc, iosEnc];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
    req.cachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    [req setValue:ZENBinaryIntegrityHash() forHTTPHeaderField:@"X-Bin-Hash"];
    [req setValue:ZEN_APP_ID forHTTPHeaderField:@"X-App-Id"];
    [req setValue:@"ZENInjectorApp/3.0" forHTTPHeaderField:@"User-Agent"];

    [[ZENSecureSession() dataTaskWithRequest:req completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
        dispatch_async(dispatch_get_main_queue(), ^{
            NSDictionary *j = d ? [NSJSONSerialization JSONObjectWithData:d options:0 error:nil] : nil;
            if (!e && [j[@"valid"] boolValue]) {
                NSString *sTok = [j[@"session_token"] isKindOfClass:NSString.class] ? j[@"session_token"] : @"";
                NSString *eKey = [j[@"enc_key"] isKindOfClass:NSString.class] ? j[@"enc_key"] : @"";
                ZENSetSessionCreds([[key stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] uppercaseString], sTok, eKey);
                [[NSUserDefaults standardUserDefaults] setObject:[[key stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] uppercaseString] forKey:kSavedKey];
                [[NSUserDefaults standardUserDefaults] setBool:YES forKey:kSaveKeyToggle];
                [[NSUserDefaults standardUserDefaults] setObject:j[@"created_at"] ?: @"N/A" forKey:kKeyCreatedAt];
                [[NSUserDefaults standardUserDefaults] setObject:j[@"expires_at"] ?: @"PERMANENT" forKey:kKeyExpiresAt];

                NSString *rawTier = [j[@"key_type"] isKindOfClass:NSString.class] ? [j[@"key_type"] lowercaseString]
                                  : ([j[@"tier"] isKindOfClass:NSString.class] ? [j[@"tier"] lowercaseString] : nil);
                if (!rawTier.length) {
                    if ([key containsString:@"ADMIN"]) rawTier = @"admin";
                    else if ([key containsString:@"FREE"]) rawTier = @"free";
                    else rawTier = @"premium";
                }
                [[NSUserDefaults standardUserDefaults] setObject:rawTier forKey:kKeyTier];
                [[NSUserDefaults standardUserDefaults] synchronize];
                if (completion) completion(YES);
            } else {
                if (completion) completion(NO);
            }
        });
    }] resume];
}

-(void)showBlockingGateWithTitle:(NSString*)title message:(NSString*)message canRetry:(BOOL)canRetry {
    UIView *uv = [[UIView alloc] initWithFrame:self.view.bounds];
    uv.backgroundColor = [ZENTheme black05];
    uv.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    ZENAddModernBackground(uv);
    ZENAddFallingParticles(uv);

    UIView *card = [UIView new]; card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [ZENTheme black12];
    card.layer.cornerRadius = 24; card.layer.borderWidth = 1.4; card.layer.borderColor = ZENRed.CGColor;
    card.layer.shadowColor = ZENRed.CGColor; card.layer.shadowRadius = 22; card.layer.shadowOpacity = 0.45; card.layer.shadowOffset = CGSizeZero;
    [uv addSubview:card];

    UIImageView *ico = [UIImageView new]; ico.translatesAutoresizingMaskIntoConstraints = NO;
    ico.image = [UIImage systemImageNamed:@"shield.slash.fill"]; ico.tintColor = [ZENTheme danger];
    [card addSubview:ico];

    UILabel *t = [UILabel new]; t.translatesAutoresizingMaskIntoConstraints = NO;
    t.text = title; t.font = [UIFont systemFontOfSize:19 weight:UIFontWeightBlack];
    t.textColor = [ZENTheme silverHi]; t.textAlignment = NSTextAlignmentCenter;
    [card addSubview:t];

    UILabel *m = [UILabel new]; m.translatesAutoresizingMaskIntoConstraints = NO;
    m.text = message; m.font = [UIFont systemFontOfSize:13 weight:UIFontWeightMedium];
    m.textColor = [ZENTheme silverMid]; m.textAlignment = NSTextAlignmentCenter; m.numberOfLines = 0;
    [card addSubview:m];

    [self.view addSubview:uv];
    NSMutableArray *cs = [@[
        [card.centerXAnchor constraintEqualToAnchor:uv.centerXAnchor],
        [card.centerYAnchor constraintEqualToAnchor:uv.centerYAnchor],
        [card.widthAnchor constraintEqualToConstant:300],
        [ico.topAnchor constraintEqualToAnchor:card.topAnchor constant:26],
        [ico.centerXAnchor constraintEqualToAnchor:card.centerXAnchor],
        [ico.widthAnchor constraintEqualToConstant:52], [ico.heightAnchor constraintEqualToConstant:52],
        [t.topAnchor constraintEqualToAnchor:ico.bottomAnchor constant:14],
        [t.centerXAnchor constraintEqualToAnchor:card.centerXAnchor],
        [m.topAnchor constraintEqualToAnchor:t.bottomAnchor constant:10],
        [m.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:20],
        [m.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-20],
    ] mutableCopy];

    if (canRetry) {
        UIButton *rb = [UIButton buttonWithType:UIButtonTypeSystem]; rb.translatesAutoresizingMaskIntoConstraints = NO;
        [rb setTitle:@"RETRY" forState:0]; [rb setTitleColor:[ZENTheme black05] forState:0];
        rb.titleLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightBlack];
        rb.backgroundColor = ZENRed; rb.layer.cornerRadius = 14;
        [ZENTheme applySilverPrimaryButton:rb radius:14];
        [rb addTarget:self action:@selector(retryFromGate:) forControlEvents:UIControlEventTouchUpInside];
        [card addSubview:rb];
        [cs addObjectsFromArray:@[
            [rb.topAnchor constraintEqualToAnchor:m.bottomAnchor constant:18],
            [rb.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:20],
            [rb.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-20],
            [rb.heightAnchor constraintEqualToConstant:44],
            [rb.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-22],
        ]];
    } else {
        [cs addObject:[m.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-26]];
    }
    [NSLayoutConstraint activateConstraints:cs];
}
-(void)retryFromGate:(UIButton*)b {
    UIView *uv = b.superview.superview;
    [uv removeFromSuperview];
    [self showLoadingScreen];
}
-(void)showUnsupportedDeviceScreen {
    UIView *uv = [[UIView alloc] initWithFrame:self.view.bounds];
    uv.backgroundColor = [ZENTheme black05];
    uv.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    ZENAddModernBackground(uv);
    ZENAddFallingParticles(uv);

    UIView *card = [UIView new]; card.translatesAutoresizingMaskIntoConstraints = NO;
    card.backgroundColor = [ZENTheme black12];
    card.layer.cornerRadius = 24; card.layer.borderWidth = 1.4; card.layer.borderColor = ZENRed.CGColor;
    card.layer.shadowColor = ZENRed.CGColor; card.layer.shadowRadius = 22; card.layer.shadowOpacity = 0.45; card.layer.shadowOffset = CGSizeZero;
    [uv addSubview:card];

    UIImageView *ico = [UIImageView new]; ico.translatesAutoresizingMaskIntoConstraints = NO;
    ico.image = [UIImage systemImageNamed:@"xmark.octagon.fill"]; ico.tintColor = [ZENTheme danger];
    [card addSubview:ico];

    UILabel *t = [UILabel new]; t.translatesAutoresizingMaskIntoConstraints = NO;
    t.text = @"DEVICE NOT SUPPORTED"; t.font = [UIFont systemFontOfSize:19 weight:UIFontWeightBlack];
    t.textColor = [ZENTheme silverHi]; t.textAlignment = NSTextAlignmentCenter;
    [card addSubview:t];

    UILabel *m = [UILabel new]; m.translatesAutoresizingMaskIntoConstraints = NO;
    m.text = [NSString stringWithFormat:@"iOS %@ is not supported by ZEN PROXY.\nUpgrade or use a supported iOS version.", [UIDevice currentDevice].systemVersion];
    m.font = [UIFont systemFontOfSize:13 weight:UIFontWeightMedium];
    m.textColor = [ZENTheme silverMid]; m.textAlignment = NSTextAlignmentCenter; m.numberOfLines = 0;
    [card addSubview:m];

    [self.view addSubview:uv];
    [NSLayoutConstraint activateConstraints:@[
        [card.centerXAnchor constraintEqualToAnchor:uv.centerXAnchor],
        [card.centerYAnchor constraintEqualToAnchor:uv.centerYAnchor],
        [card.widthAnchor constraintEqualToConstant:300],
        [ico.topAnchor constraintEqualToAnchor:card.topAnchor constant:26],
        [ico.centerXAnchor constraintEqualToAnchor:card.centerXAnchor],
        [ico.widthAnchor constraintEqualToConstant:52], [ico.heightAnchor constraintEqualToConstant:52],
        [t.topAnchor constraintEqualToAnchor:ico.bottomAnchor constant:14],
        [t.centerXAnchor constraintEqualToAnchor:card.centerXAnchor],
        [m.topAnchor constraintEqualToAnchor:t.bottomAnchor constant:10],
        [m.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:20],
        [m.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-20],
        [m.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-26],
    ]];
}

-(void)showAuthAnimated {
    [self showAuth];
    UIViewController *auth = self.childViewControllers.lastObject;
    if (auth) {
        auth.view.alpha = 0;
        auth.view.transform = CGAffineTransformMakeScale(0.95, 0.95);
        [UIView animateWithDuration:0.42 delay:0.05 usingSpringWithDamping:0.85 initialSpringVelocity:0.5 options:0 animations:^{
            auth.view.alpha = 1.0;
            auth.view.transform = CGAffineTransformIdentity;
        } completion:nil];
    }
}

-(void)showMaintenanceWithMessage:(NSString*)msg channel:(NSString*)chan {
    for(UIViewController*c in self.childViewControllers){[c willMoveToParentViewController:nil];[c.view removeFromSuperview];[c removeFromParentViewController];}
    ZENMaintenanceVC *m = [ZENMaintenanceVC new];
    m.message = msg;
    m.channelUrl = chan;
    __weak typeof(self) ws = self;
    m.onRetrySuccess = ^{
        [ws showLoadingScreen];
    };
    [self addChildViewController:m];
    m.view.frame = self.view.bounds;
    m.view.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [self.view insertSubview:m.view atIndex:0];
    [m didMoveToParentViewController:self];
    [self setNeedsStatusBarAppearanceUpdate];
}
-(void)showFilesGate{
    for(UIViewController*c in self.childViewControllers){[c willMoveToParentViewController:nil];[c.view removeFromSuperview];[c removeFromParentViewController];}
    ZENFilesGateVC*g=[ZENFilesGateVC new];
    __weak typeof(self) ws=self;
    g.onVerified=^{[ws showAuth];};
    [self addChildViewController:g];g.view.frame=self.view.bounds;
    g.view.autoresizingMask=UIViewAutoresizingFlexibleWidth|UIViewAutoresizingFlexibleHeight;
    [self.view insertSubview:g.view atIndex:0];[g didMoveToParentViewController:self];
    [self setNeedsStatusBarAppearanceUpdate];
}
-(void)showAuth{
    for(UIViewController*c in self.childViewControllers){[c willMoveToParentViewController:nil];[c.view removeFromSuperview];[c removeFromParentViewController];}
    ZENAuthVC*a=[ZENAuthVC new];
    __weak typeof(self) ws=self;
    a.onAuth=^{[ws zenProceedAfterAuth];};
    [self addChildViewController:a];a.view.frame=self.view.bounds;
    a.view.autoresizingMask=UIViewAutoresizingFlexibleWidth|UIViewAutoresizingFlexibleHeight;
    [self.view insertSubview:a.view atIndex:0];[a didMoveToParentViewController:self];
    [self setNeedsStatusBarAppearanceUpdate];
}
// After a verified key: ask for name + avatar once per key, then enter the app.
-(void)zenProceedAfterAuth{
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSString *key = [[ud stringForKey:kSavedKey] uppercaseString] ?: @"";
    NSString *setupKey = [[ud stringForKey:@"zen_profile_setup_key"] uppercaseString] ?: @"";
    BOOL done = [ud boolForKey:@"zen_profile_setup_done"];
    BOOL needsSetup = (!done || (setupKey.length && key.length && ![setupKey isEqualToString:key]));
    if (!needsSetup) { [self showMain]; return; }
    for(UIViewController*c in self.childViewControllers){[c willMoveToParentViewController:nil];[c.view removeFromSuperview];[c removeFromParentViewController];}
    ZENProfileSetupVC *p = [ZENProfileSetupVC new];
    __weak typeof(self) wp = self;
    p.onComplete = ^{
        __strong typeof(wp) sv = wp;
        if (sv) [sv showMain];
    };
    [self addChildViewController:p];
    p.view.frame = self.view.bounds;
    p.view.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [self.view insertSubview:p.view atIndex:0];
    [p didMoveToParentViewController:self];
    [self setNeedsStatusBarAppearanceUpdate];
}
-(void)showMain{
    for(UIViewController*c in self.childViewControllers){[c willMoveToParentViewController:nil];[c.view removeFromSuperview];[c removeFromParentViewController];}
    ZENMainVC*m=[ZENMainVC new];
    [self addChildViewController:m];m.view.frame=self.view.bounds;
    m.view.autoresizingMask=UIViewAutoresizingFlexibleWidth|UIViewAutoresizingFlexibleHeight;
    [self.view insertSubview:m.view atIndex:0];[m didMoveToParentViewController:self];
    [self setNeedsStatusBarAppearanceUpdate];

    // Every successful login/restart must open on the premium Home screen,
    // from which the user drills down App/Game -> Category -> Functions.
    dispatch_async(dispatch_get_main_queue(), ^{
        [m showHomeScreen];
    });
}
@end
