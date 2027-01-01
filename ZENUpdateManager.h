//
//  ZENUpdateManager.h
//  ZEN-FILZA
//
//  Real online app-update check + update flow (same architecture as the Robo app):
//   - static update.json manifest (raw GitHub + jsDelivr mirrors)
//   - GitHub Releases API fallback
//   - semantic numeric version compare against CFBundleShortVersionString
//   - genuine download of the published IPA with progress + installer hand-off
//

#import <UIKit/UIKit.h>

@interface ZENUpdateInfo : NSObject
@property (nonatomic, copy) NSString *version;
@property (nonatomic, copy) NSString *notes;
@property (nonatomic, strong) NSURL *pageURL;
@property (nonatomic, strong) NSURL *ipaURL;
@end

@interface ZENUpdateManager : NSObject
+ (NSString *)localVersion;
+ (NSString *)normalizeVersion:(NSString *)version;
+ (BOOL)isVersion:(NSString *)remote newerThan:(NSString *)local;
+ (void)checkForUpdateWithHWID:(NSString *)hwid
                    completion:(void (^)(ZENUpdateInfo *update, NSError *error))completion;
@end

@interface ZENUpdateVC : UIViewController
@property (nonatomic, strong) ZENUpdateInfo *updateInfo;
@property (nonatomic, copy) NSString *currentVersion;
@property (nonatomic, copy) void (^onContinue)(void);
- (instancetype)initWithUpdate:(ZENUpdateInfo *)update currentVersion:(NSString *)currentVersion;
@end
