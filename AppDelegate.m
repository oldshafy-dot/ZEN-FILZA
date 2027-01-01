#import "AppDelegate.h"
#import "WQJesterBridge.h"
#import "ZENFileService.h"
#import "ZENInjectorVC.h"
#import "ZENSecurity.h"
#import "ZENTheme.h"
#import <BackgroundTasks/BackgroundTasks.h>

#define kServerBase ZENServerBaseURL()

static NSString *const kJesterBgTaskId = @"com.zen.proxy.refresh";

@implementation AppDelegate

- (void)scheduleJesterBgRefresh {
    if (@available(iOS 13.0, *)) {
        BGAppRefreshTaskRequest *req = [[BGAppRefreshTaskRequest alloc] initWithIdentifier:kJesterBgTaskId];
        req.earliestBeginDate = [NSDate dateWithTimeIntervalSinceNow:5 * 60];
        NSError *err = nil;
        [[BGTaskScheduler sharedScheduler] submitTaskRequest:req error:&err];
    }
}

- (void)fetchNotificationsInBackgroundWithCompletion:(void (^)(BOOL hasNew))completion {
    NSString *urlStr = [NSString stringWithFormat:@"%@/notifications", kServerBase];
    NSURL *url = [NSURL URLWithString:urlStr];
    if (!url) { if (completion) completion(NO); return; }
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
    [request setValue:ZEN_APP_ID forHTTPHeaderField:@"X-App-Id"];

    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.timeoutIntervalForRequest = 8;
    NSURLSession *sess = [NSURLSession sessionWithConfiguration:cfg];
    [[sess dataTaskWithRequest:request completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        if (!data || err) { if (completion) completion(NO); return; }
        id json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (![json isKindOfClass:NSDictionary.class]) { if (completion) completion(NO); return; }
        NSArray *items = json[@"notifications"];
        if (![items isKindOfClass:NSArray.class] || items.count == 0) { if (completion) completion(NO); return; }
        NSString *lastId = [[NSUserDefaults standardUserDefaults] stringForKey:@"ZENLastNotifId"] ?: @"";
        NSDictionary *latest = items.firstObject;
        NSString *nid = [NSString stringWithFormat:@"%@", latest[@"id"] ?: @""];
        if (nid.length > 0 && ![nid isEqualToString:lastId]) {
            [[NSUserDefaults standardUserDefaults] setObject:nid forKey:@"ZENLastNotifId"];
            if (completion) completion(YES);
            return;
        }
        if (completion) completion(NO);
    }] resume];
}

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    // Notification permission is requested at the proper point: when the user
    // enables notifications in Settings (or first online notification setup),
    // never as a cold-launch popup. Only re-register if already authorized.
    [UNUserNotificationCenter.currentNotificationCenter getNotificationSettingsWithCompletionHandler:^(UNNotificationSettings *settings) {
        if (settings.authorizationStatus == UNAuthorizationStatusAuthorized ||
            settings.authorizationStatus == UNAuthorizationStatusProvisional) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [[UIApplication sharedApplication] registerForRemoteNotifications];
            });
        }
    }];
    [application setMinimumBackgroundFetchInterval:UIApplicationBackgroundFetchIntervalMinimum];
    if (@available(iOS 13.0, *)) {
        [[BGTaskScheduler sharedScheduler] registerForTaskWithIdentifier:kJesterBgTaskId usingQueue:nil launchHandler:^(BGTask * _Nonnull task) {
            [self scheduleJesterBgRefresh];
            __block BOOL finished = NO;
            task.expirationHandler = ^{ finished = YES; };
            [self fetchNotificationsInBackgroundWithCompletion:^(BOOL hasNew) {
                if (!finished) {
                    finished = YES;
                    [task setTaskCompletedWithSuccess:YES];
                }
            }];
        }];
        [self scheduleJesterBgRefresh];
    }

    // ── ZEN Black / Silver / Glass global theme ──────────────────────
    [ZENTheme applyGlobalAppearance];

    UIColor *bg = [ZENTheme black05];
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.backgroundColor = bg;
    if (@available(iOS 13.0, *)) {
        // Theme is Dark by default; the in-app Appearance page can switch to the
        // Light silver-glass palette (persisted via zen_theme_light).
        self.window.overrideUserInterfaceStyle = [ZENTheme isLightMode]
            ? UIUserInterfaceStyleLight : UIUserInterfaceStyleDark;
    }
    self.window.tintColor = [ZENTheme silver];
    ZENInjectorVC *vc = [[ZENInjectorVC alloc] init];
    self.window.rootViewController = vc;
    [self.window makeKeyAndVisible];
    self.window.backgroundColor = bg;
    return YES;
}

- (void)userNotificationCenter:(UNUserNotificationCenter *)center willPresentNotification:(UNNotification *)notification withCompletionHandler:(void (^)(UNNotificationPresentationOptions))completionHandler {
    if (@available(iOS 14.0, *)) {
        completionHandler(UNNotificationPresentationOptionBanner | UNNotificationPresentationOptionSound);
    } else {
        completionHandler(UNNotificationPresentationOptionAlert | UNNotificationPresentationOptionSound);
    }
}

- (void)application:(UIApplication *)application performFetchWithCompletionHandler:(void (^)(UIBackgroundFetchResult))completionHandler {
    [self fetchNotificationsInBackgroundWithCompletion:^(BOOL hasNew) {
        completionHandler(hasNew ? UIBackgroundFetchResultNewData : UIBackgroundFetchResultNoData);
    }];
}

@end
