#import "ZENUpdateManager.h"
#import "ZENTheme.h"
#import "ZENSecurity.h"

static NSString *const kZenUpdateRepoLatestPage = @"https://github.com/oldshafy-dot/ZEN-FILZA/releases/latest";
static NSString *const kZenUpdateReleasesAPI = @"https://api.github.com/repos/oldshafy-dot/ZEN-FILZA/releases/latest";

@implementation ZENUpdateInfo
@end

@implementation ZENUpdateManager

+ (NSString *)localVersion {
    NSString *v = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
    if (![v isKindOfClass:NSString.class] || !v.length) v = @"1.0";
    return v;
}

+ (NSString *)normalizeVersion:(NSString *)version {
    if (![version isKindOfClass:NSString.class]) return @"";
    NSString *value = [version stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if ([value.lowercaseString hasPrefix:@"v"]) value = [value substringFromIndex:1];
    return value;
}

+ (NSArray<NSNumber *> *)numericParts:(NSString *)version {
    NSString *norm = [self normalizeVersion:version];
    NSRange dash = [norm rangeOfString:@"-"];
    if (dash.location != NSNotFound) norm = [norm substringToIndex:dash.location];
    NSMutableArray<NSNumber *> *parts = [NSMutableArray array];
    for (NSString *seg in [norm componentsSeparatedByString:@"."]) {
        NSString *digits = @"";
        for (NSUInteger i = 0; i < seg.length; i++) {
            unichar ch = [seg characterAtIndex:i];
            if (ch >= '0' && ch <= '9') digits = [digits stringByAppendingFormat:@"%C", ch];
        }
        [parts addObject:@(digits.integerValue)];
    }
    return parts;
}

+ (BOOL)isVersion:(NSString *)remote newerThan:(NSString *)local {
    if (![remote isKindOfClass:NSString.class] || !remote.length) return NO;
    NSArray<NSNumber *> *r = [self numericParts:remote];
    NSArray<NSNumber *> *l = [self numericParts:local];
    NSUInteger count = MAX(r.count, l.count);
    for (NSUInteger i = 0; i < count; i++) {
        NSInteger rv = i < r.count ? r[i].integerValue : 0;
        NSInteger lv = i < l.count ? l[i].integerValue : 0;
        if (rv != lv) return rv > lv;
    }
    return NO;
}

+ (void)fetchJSONFromURLString:(NSString *)urlString completion:(void (^)(id json, NSError *error))completion {
    NSURL *url = [NSURL URLWithString:urlString];
    if (!url) {
        completion(nil, [NSError errorWithDomain:@"zen.update" code:-1 userInfo:@{NSLocalizedDescriptionKey: @"Invalid URL"}]);
        return;
    }
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.cachePolicy = NSURLRequestReloadIgnoringLocalAndRemoteCacheData;
    req.timeoutInterval = 6.0;
    [req setValue:@"no-cache, no-store, must-revalidate" forHTTPHeaderField:@"Cache-Control"];
    [req setValue:@"no-cache" forHTTPHeaderField:@"Pragma"];
    [req setValue:[NSString stringWithFormat:@"ZENInjector/%@ (update-check)", [self localVersion]] forHTTPHeaderField:@"User-Agent"];
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        if (!data || error) {
            completion(nil, error ?: [NSError errorWithDomain:@"zen.update" code:-2 userInfo:nil]);
            return;
        }
        NSInteger status = [response isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)response).statusCode : 200;
        if (status < 200 || status >= 300) {
            completion(nil, [NSError errorWithDomain:@"zen.update" code:status userInfo:nil]);
            return;
        }
        NSError *jsonErr = nil;
        id json = [NSJSONSerialization JSONObjectWithData:data options:0 error:&jsonErr];
        if (!json || jsonErr) {
            completion(nil, jsonErr ?: [NSError errorWithDomain:@"zen.update" code:-3 userInfo:nil]);
            return;
        }
        completion(json, nil);
    }] resume];
}

+ (void)fetchManifestCompletion:(void (^)(NSDictionary *manifest))completion {
    NSString *stamp = [NSString stringWithFormat:@"%ld", (long)([[NSDate date] timeIntervalSince1970] / 60.0)];
    NSArray<NSString *> *bases = @[
        @"https://raw.githubusercontent.com/oldshafy-dot/ZEN-FILZA/main/update.json",
        @"https://cdn.jsdelivr.net/gh/oldshafy-dot/ZEN-FILZA@main/update.json",
        @"https://fastly.jsdelivr.net/gh/oldshafy-dot/ZEN-FILZA@main/update.json"
    ];
    // Query every mirror concurrently and keep the NEWEST valid manifest. A CDN
    // mirror can serve a cached older update.json, so the first response must not
    // win; waiting for the newest prevents a stale cache from masking an update.
    NSObject *lock = [NSObject new];
    __block NSDictionary *best = nil;
    __block NSString *bestVersion = @"";
    __block NSInteger pending = (NSInteger)bases.count;
    for (NSString *base in bases) {
        NSString *urlStr = [NSString stringWithFormat:@"%@?t=%@", base, stamp];
        [self fetchJSONFromURLString:urlStr completion:^(id json, NSError *error) {
            NSDictionary *valid = nil;
            NSString *validVersion = @"";
            if (!error && [json isKindOfClass:NSDictionary.class]) {
                NSDictionary *d = (NSDictionary *)json;
                NSString *v = [self normalizeVersion:d[@"version"]];
                if (v.length) { valid = d; validVersion = v; }
            }
            NSDictionary *result = nil;
            @synchronized (lock) {
                if (valid && (!best || [self isVersion:validVersion newerThan:bestVersion])) {
                    best = valid;
                    bestVersion = validVersion;
                }
                if (--pending == 0) result = best;
            }
            if (result) {
                if (completion) completion(result);
            }
        }];
    }
}

+ (void)fetchReleaseCompletion:(void (^)(NSDictionary *release))completion {
    [self fetchJSONFromURLString:kZenUpdateReleasesAPI completion:^(id json, NSError *error) {
        if (!error && [json isKindOfClass:NSDictionary.class]) completion((NSDictionary *)json);
        else completion(nil);
    }];
}

+ (void)fetchConfigVersionWithHWID:(NSString *)hwid completion:(void (^)(NSString *version))completion {
    NSString *stamp = [NSString stringWithFormat:@"%ld", (long)[[NSDate date] timeIntervalSince1970]];
    NSString *urlStr = [NSString stringWithFormat:@"%@/api/v2/config?app=%@&t=%@", ZENServerBaseURL(), ZEN_APP_ID, stamp];
    NSURL *url = [NSURL URLWithString:urlStr];
    if (!url) { completion(@""); return; }
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.cachePolicy = NSURLRequestReloadIgnoringLocalAndRemoteCacheData;
    req.timeoutInterval = 6.0;
    [req setValue:@"no-cache, no-store, must-revalidate" forHTTPHeaderField:@"Cache-Control"];
    [req setValue:@"no-cache" forHTTPHeaderField:@"Pragma"];
    [req setValue:[NSString stringWithFormat:@"ZENInjector/%@ (update-check)", [self localVersion]] forHTTPHeaderField:@"User-Agent"];
    // Use the same signed request format as the rest of the app so the live config
    // version is readable even when the endpoint requires an active session.
    ZENSignRequest(req, hwid);
    [[ZENSecureSession() dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        NSString *ver = @"";
        if (data && !error) {
            NSInteger status = [response isKindOfClass:NSHTTPURLResponse.class] ? ((NSHTTPURLResponse *)response).statusCode : 200;
            if (status >= 200 && status < 300) {
                id json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
                if ([json isKindOfClass:NSDictionary.class]) {
                    id v = ((NSDictionary *)json)[@"version"];
                    if ([v isKindOfClass:NSDictionary.class]) v = ((NSDictionary *)v)[@"current"];
                    if ([v isKindOfClass:NSString.class]) ver = (NSString *)v;
                }
            }
        }
        completion(ver);
    }] resume];
}

+ (void)checkForUpdateWithHWID:(NSString *)hwid
                    completion:(void (^)(ZENUpdateInfo *update, NSError *error))completion {
    dispatch_group_t group = dispatch_group_create();
    __block NSDictionary *manifest = nil;
    __block NSDictionary *release = nil;
    __block NSString *remoteConfig = @"";

    // All three online sources are queried in parallel so a blocked CDN/GitHub API
    // never hides the live config version, and a newer release can never be masked
    // by an older cached manifest.
    dispatch_group_enter(group);
    [self fetchManifestCompletion:^(NSDictionary *m) {
        manifest = m;
        dispatch_group_leave(group);
    }];

    dispatch_group_enter(group);
    [self fetchReleaseCompletion:^(NSDictionary *r) {
        release = r;
        dispatch_group_leave(group);
    }];

    dispatch_group_enter(group);
    [self fetchConfigVersionWithHWID:hwid completion:^(NSString *v) {
        remoteConfig = v ?: @"";
        dispatch_group_leave(group);
    }];

    dispatch_group_notify(group, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        NSString *local = [self localVersion];
        NSString *manifestVersion = manifest ? [self normalizeVersion:manifest[@"version"]] : @"";
        NSString *releaseVersion = release ? [self normalizeVersion:release[@"tag_name"]] : @"";
        // Live dashboard config version is the fallback when GitHub is unreachable.
        NSString *cfgVersion = [self normalizeVersion:remoteConfig ?: @""];

        // Highest known online version wins.
        NSString *remote = @"";
        if (manifestVersion.length) remote = manifestVersion;
        if (releaseVersion.length && [self isVersion:releaseVersion newerThan:remote]) remote = releaseVersion;
        if (cfgVersion.length && [self isVersion:cfgVersion newerThan:remote]) remote = cfgVersion;

        ZENUpdateInfo *info = nil;
        if (remote.length && [self isVersion:remote newerThan:local]) {
            info = [ZENUpdateInfo new];
            info.version = remote;
            NSString *notes = @"";
            NSURL *pageURL = nil;
            NSURL *ipaURL = nil;
            BOOL configWins = cfgVersion.length && [self isVersion:cfgVersion newerThan:manifestVersion] && [self isVersion:cfgVersion newerThan:releaseVersion];
            BOOL useManifest = !configWins && manifestVersion.length && ![self isVersion:releaseVersion newerThan:manifestVersion];
            BOOL useRelease = !configWins && !useManifest && releaseVersion.length;
            if (useManifest) {
                if ([manifest[@"notes"] isKindOfClass:NSString.class]) notes = manifest[@"notes"];
                if ([manifest[@"page"] isKindOfClass:NSString.class] && [manifest[@"page"] length]) pageURL = [NSURL URLWithString:manifest[@"page"]];
                if ([manifest[@"ipa"] isKindOfClass:NSString.class] && [manifest[@"ipa"] length]) {
                    NSURL *u = [NSURL URLWithString:manifest[@"ipa"]];
                    if (u && [u.pathExtension.lowercaseString isEqualToString:@"ipa"]) ipaURL = u;
                }
            } else if (useRelease) {
                if ([release[@"body"] isKindOfClass:NSString.class]) notes = release[@"body"];
                if ([release[@"html_url"] isKindOfClass:NSString.class] && [release[@"html_url"] length]) pageURL = [NSURL URLWithString:release[@"html_url"]];
                NSArray *assets = [release[@"assets"] isKindOfClass:NSArray.class] ? release[@"assets"] : @[];
                for (id a in assets) {
                    if (![a isKindOfClass:NSDictionary.class]) continue;
                    NSString *an = [a[@"name"] isKindOfClass:NSString.class] ? a[@"name"] : @"";
                    NSString *au = [a[@"browser_download_url"] isKindOfClass:NSString.class] ? a[@"browser_download_url"] : @"";
                    if ([an.lowercaseString hasSuffix:@".ipa"] && au.length) {
                        ipaURL = [NSURL URLWithString:au];
                        break;
                    }
                }
                if (!notes.length && [manifest[@"notes"] isKindOfClass:NSString.class]) notes = manifest[@"notes"];
            } else {
                // Only the live config version is newer: open the update page.
                if ([manifest[@"notes"] isKindOfClass:NSString.class]) notes = manifest[@"notes"];
            }
            if (!pageURL) pageURL = [NSURL URLWithString:kZenUpdateRepoLatestPage];
            if (notes.length > 1200) notes = [[notes substringToIndex:1200] stringByAppendingString:@"..."];
            info.pageURL = pageURL;
            info.ipaURL = ipaURL;
            info.notes = notes;
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if (completion) completion(info, nil);
        });
    });
}

@end

#pragma mark - ZENUpdateVC

@interface ZENUpdateVC () <NSURLSessionDownloadDelegate, UIDocumentInteractionControllerDelegate>
@property (nonatomic, strong) UIProgressView *progressView;
@property (nonatomic, strong) UILabel *statusLbl;
@property (nonatomic, strong) UIButton *primaryBtn;
@property (nonatomic, strong) UIButton *pageBtn;
@property (nonatomic, strong) UIButton *continueBtn;
@property (nonatomic, strong) NSURLSession *downloadSession;
@property (nonatomic, strong) NSURLSessionDownloadTask *downloadTask;
@property (nonatomic, strong) NSURL *downloadedFileURL;
@property (nonatomic, strong) UIDocumentInteractionController *docController;
@property (nonatomic, assign) BOOL downloading;
@property (nonatomic, assign) BOOL handled;
@property (nonatomic, assign) BOOL continued;
@end

@implementation ZENUpdateVC {
    UILabel *_eyebrow;
    UILabel *_titleLbl;
    UILabel *_versionLbl;
    UITextView *_notesView;
}

- (instancetype)initWithUpdate:(ZENUpdateInfo *)update currentVersion:(NSString *)currentVersion {
    self = [super initWithNibName:nil bundle:nil];
    if (self) {
        _updateInfo = update;
        _currentVersion = [currentVersion copy] ?: @"1.0";
    }
    return self;
}

- (UIStatusBarStyle)preferredStatusBarStyle { return UIStatusBarStyleLightContent; }

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [ZENTheme black05];

    _eyebrow = [UILabel new];
    _eyebrow.translatesAutoresizingMaskIntoConstraints = NO;
    _eyebrow.text = @"SOFTWARE UPDATE";
    _eyebrow.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightBold];
    _eyebrow.textColor = [ZENTheme silverMute];
    _eyebrow.textAlignment = NSTextAlignmentCenter;
    [self.view addSubview:_eyebrow];

    _titleLbl = [UILabel new];
    _titleLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _titleLbl.text = @"Update Available";
    _titleLbl.font = [UIFont systemFontOfSize:28 weight:UIFontWeightHeavy];
    _titleLbl.textColor = [ZENTheme silverHi];
    _titleLbl.textAlignment = NSTextAlignmentCenter;
    [self.view addSubview:_titleLbl];

    _versionLbl = [UILabel new];
    _versionLbl.translatesAutoresizingMaskIntoConstraints = NO;
    _versionLbl.text = [NSString stringWithFormat:@"INSTALLED %@  ->  LATEST %@", self.currentVersion, self.updateInfo.version ?: @"?" ];
    _versionLbl.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightBold];
    _versionLbl.textColor = [ZENTheme silver];
    _versionLbl.textAlignment = NSTextAlignmentCenter;
    _versionLbl.adjustsFontSizeToFitWidth = YES;
    _versionLbl.minimumScaleFactor = 0.7;
    [self.view addSubview:_versionLbl];

    UIView *notesCard = [UIView new];
    notesCard.translatesAutoresizingMaskIntoConstraints = NO;
    notesCard.backgroundColor = [ZENTheme black12];
    notesCard.layer.cornerRadius = 18;
    notesCard.layer.borderWidth = 1.0;
    notesCard.layer.borderColor = [ZENTheme hairline].CGColor;
    [self.view addSubview:notesCard];

    _notesView = [UITextView new];
    _notesView.translatesAutoresizingMaskIntoConstraints = NO;
    _notesView.backgroundColor = UIColor.clearColor;
    _notesView.editable = NO;
    _notesView.selectable = NO;
    _notesView.scrollEnabled = YES;
    _notesView.textContainerInset = UIEdgeInsetsMake(12, 12, 12, 12);
    _notesView.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightMedium];
    _notesView.textColor = [ZENTheme silverMid];
    NSString *notes = self.updateInfo.notes.length ? self.updateInfo.notes : @"A new version of ZEN is available. Download and install the latest signed package, then continue to load the latest dashboard content.";
    _notesView.text = notes;
    [notesCard addSubview:_notesView];
    [NSLayoutConstraint activateConstraints:@[
        [_notesView.topAnchor constraintEqualToAnchor:notesCard.topAnchor],
        [_notesView.bottomAnchor constraintEqualToAnchor:notesCard.bottomAnchor],
        [_notesView.leadingAnchor constraintEqualToAnchor:notesCard.leadingAnchor constant:4],
        [_notesView.trailingAnchor constraintEqualToAnchor:notesCard.trailingAnchor constant:-4],
    ]];

    self.progressView = [[UIProgressView alloc] initWithProgressViewStyle:UIProgressViewStyleDefault];
    self.progressView.translatesAutoresizingMaskIntoConstraints = NO;
    self.progressView.progressTintColor = [ZENTheme silver];
    self.progressView.trackTintColor = [[ZENTheme silver] colorWithAlphaComponent:0.16];
    self.progressView.progress = 0.0;
    self.progressView.hidden = YES;
    [self.view addSubview:self.progressView];

    self.statusLbl = [UILabel new];
    self.statusLbl.translatesAutoresizingMaskIntoConstraints = NO;
    self.statusLbl.text = @"Preparing update...";
    self.statusLbl.font = [UIFont systemFontOfSize:12 weight:UIFontWeightSemibold];
    self.statusLbl.textColor = [ZENTheme silverMid];
    self.statusLbl.textAlignment = NSTextAlignmentCenter;
    self.statusLbl.numberOfLines = 0;
    [self.view addSubview:self.statusLbl];

    self.primaryBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    self.primaryBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [self.primaryBtn setTitleColor:[ZENTheme black05] forState:UIControlStateNormal];
    self.primaryBtn.titleLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightBlack];
    self.primaryBtn.layer.cornerRadius = 15;
    [ZENTheme applySilverPrimaryButton:self.primaryBtn radius:15];
    [self.primaryBtn addTarget:self action:@selector(primaryTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:self.primaryBtn];

    self.pageBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    self.pageBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [self.pageBtn setTitle:@"UPDATE PAGE" forState:UIControlStateNormal];
    [self.pageBtn setTitleColor:[ZENTheme silverHi] forState:UIControlStateNormal];
    self.pageBtn.titleLabel.font = [UIFont systemFontOfSize:12.5 weight:UIFontWeightBlack];
    self.pageBtn.backgroundColor = [ZENTheme glassFillHi];
    self.pageBtn.layer.cornerRadius = 15;
    self.pageBtn.layer.borderWidth = 1.0;
    self.pageBtn.layer.borderColor = [ZENTheme hairlineStrong].CGColor;
    [self.pageBtn addTarget:self action:@selector(openUpdatePage) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:self.pageBtn];

    self.continueBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    self.continueBtn.translatesAutoresizingMaskIntoConstraints = NO;
    [self.continueBtn setTitle:@"CONTINUE TO ZEN" forState:UIControlStateNormal];
    [self.continueBtn setTitleColor:[ZENTheme black05] forState:UIControlStateNormal];
    self.continueBtn.titleLabel.font = [UIFont systemFontOfSize:13 weight:UIFontWeightBlack];
    self.continueBtn.layer.cornerRadius = 15;
    [ZENTheme applySilverPrimaryButton:self.continueBtn radius:15];
    self.continueBtn.hidden = YES;
    [self.continueBtn addTarget:self action:@selector(continueTapped) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:self.continueBtn];

    // Update flow is gated: the user continues only after the update was handled
    // (installer hand-off or update page opened). No skip shortcut.

    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [_eyebrow.topAnchor constraintEqualToAnchor:safe.topAnchor constant:36],
        [_eyebrow.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:24],
        [_eyebrow.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-24],

        [_titleLbl.topAnchor constraintEqualToAnchor:_eyebrow.bottomAnchor constant:8],
        [_titleLbl.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:20],
        [_titleLbl.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-20],

        [_versionLbl.topAnchor constraintEqualToAnchor:_titleLbl.bottomAnchor constant:8],
        [_versionLbl.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:20],
        [_versionLbl.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-20],

        [notesCard.topAnchor constraintEqualToAnchor:_versionLbl.bottomAnchor constant:22],
        [notesCard.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:20],
        [notesCard.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-20],
        [notesCard.heightAnchor constraintEqualToConstant:118],

        [self.progressView.topAnchor constraintEqualToAnchor:notesCard.bottomAnchor constant:18],
        [self.progressView.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:24],
        [self.progressView.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-24],

        [self.statusLbl.topAnchor constraintEqualToAnchor:self.progressView.bottomAnchor constant:12],
        [self.statusLbl.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:24],
        [self.statusLbl.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-24],

        [self.primaryBtn.topAnchor constraintEqualToAnchor:self.statusLbl.bottomAnchor constant:18],
        [self.primaryBtn.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:24],
        [self.primaryBtn.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-24],
        [self.primaryBtn.heightAnchor constraintEqualToConstant:50],

        [self.pageBtn.topAnchor constraintEqualToAnchor:self.primaryBtn.bottomAnchor constant:10],
        [self.pageBtn.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:24],
        [self.pageBtn.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-24],
        [self.pageBtn.heightAnchor constraintEqualToConstant:46],

        [self.continueBtn.topAnchor constraintEqualToAnchor:self.statusLbl.bottomAnchor constant:18],
        [self.continueBtn.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:24],
        [self.continueBtn.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-24],
        [self.continueBtn.heightAnchor constraintEqualToConstant:50],

        [self.pageBtn.bottomAnchor constraintLessThanOrEqualToAnchor:safe.bottomAnchor constant:-24],
        [self.primaryBtn.bottomAnchor constraintLessThanOrEqualToAnchor:safe.bottomAnchor constant:-24],
        [self.continueBtn.bottomAnchor constraintLessThanOrEqualToAnchor:safe.bottomAnchor constant:-24],
    ]];

    // Configure buttons for this update.
    if (self.updateInfo.ipaURL) {
        [self.primaryBtn setTitle:@"DOWNLOAD UPDATE" forState:UIControlStateNormal];
        self.pageBtn.hidden = (self.updateInfo.pageURL == nil);
        self.statusLbl.text = [NSString stringWithFormat:@"ZEN %@ is available. Download it to update.", self.updateInfo.version ?: @""];
    } else {
        [self.primaryBtn setTitle:@"OPEN UPDATE PAGE" forState:UIControlStateNormal];
        self.pageBtn.hidden = YES;
        self.statusLbl.text = [NSString stringWithFormat:@"ZEN %@ is available. Open the update page to install it.", self.updateInfo.version ?: @""];
    }
}

- (void)primaryTapped {
    if (self.updateInfo.ipaURL == nil) {
        [self openUpdatePage];
        return;
    }
    if (self.downloadedFileURL) {
        [self presentInstallerForFile:self.downloadedFileURL];
        return;
    }
    if (self.downloading) return;
    [self startDownload];
}

- (void)startDownload {
    NSURL *ipaURL = self.updateInfo.ipaURL;
    if (!ipaURL) return;
    self.downloading = YES;
    self.primaryBtn.enabled = NO;
    self.progressView.hidden = NO;
    self.progressView.progress = 0.0;
    self.statusLbl.text = @"Downloading update... 0%";
    self.statusLbl.textColor = [ZENTheme silverMid];

    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.timeoutIntervalForRequest = 30.0;
    cfg.timeoutIntervalForResource = 180.0;
    cfg.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    self.downloadSession = [NSURLSession sessionWithConfiguration:cfg delegate:self delegateQueue:[NSOperationQueue mainQueue]];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:ipaURL];
    req.cachePolicy = NSURLRequestReloadIgnoringLocalAndRemoteCacheData;
    [req setValue:@"ZENInjector-Update" forHTTPHeaderField:@"User-Agent"];
    [req setValue:@"no-cache" forHTTPHeaderField:@"Cache-Control"];
    self.downloadTask = [self.downloadSession downloadTaskWithRequest:req];
    [self.downloadTask resume];
}

- (void)URLSession:(NSURLSession *)session downloadTask:(NSURLSessionDownloadTask *)downloadTask
      didWriteData:(int64_t)bytesWritten totalBytesWritten:(int64_t)totalBytesWritten
totalBytesExpectedToWrite:(int64_t)totalBytesExpectedToWrite {
    if (totalBytesExpectedToWrite > 0) {
        float p = (float)totalBytesWritten / (float)totalBytesExpectedToWrite;
        self.progressView.progress = p;
        self.statusLbl.text = [NSString stringWithFormat:@"Downloading update... %d%%", (int)(p * 100.0)];
    } else if (totalBytesWritten > 0) {
        self.statusLbl.text = [NSString stringWithFormat:@"Downloading update... %lld KB", (long long)(totalBytesWritten / 1024)];
    }
}

- (void)URLSession:(NSURLSession *)session downloadTask:(NSURLSessionDownloadTask *)downloadTask didFinishDownloadingToURL:(NSURL *)location {
    NSHTTPURLResponse *hr = [downloadTask.response isKindOfClass:NSHTTPURLResponse.class] ? (NSHTTPURLResponse *)downloadTask.response : nil;
    NSInteger status = hr ? hr.statusCode : 200;
    if (status < 200 || status >= 300) {
        [self finishDownloadFailed:[NSString stringWithFormat:@"Download failed (HTTP %ld)", (long)status]];
        return;
    }
    NSFileHandle *fh = [NSFileHandle fileHandleForReadingAtPath:location.path];
    NSData *magic = [fh readDataOfLength:4];
    [fh closeFile];
    NSDictionary *attrs = [[NSFileManager defaultManager] attributesOfItemAtPath:location.path error:nil];
    unsigned long long fsize = [attrs[NSFileSize] unsignedLongLongValue];
    if (fsize < 4096 || magic.length < 2 || ((const uint8_t *)magic.bytes)[0] != 'P' || ((const uint8_t *)magic.bytes)[1] != 'K') {
        [self finishDownloadFailed:@"Downloaded file is not a valid IPA"];
        return;
    }
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *dir = [docs stringByAppendingPathComponent:@"ZEN_UPDATE"];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *verForFile = self.updateInfo.version;
    if (!verForFile.length) verForFile = @"latest";
    NSString *safeVer = [[verForFile componentsSeparatedByCharactersInSet:[[NSCharacterSet alphanumericCharacterSet] invertedSet]] componentsJoinedByString:@"."];
    if (!safeVer.length) safeVer = @"latest";
    NSString *dest = [dir stringByAppendingPathComponent:[NSString stringWithFormat:@"ZEN-%@.ipa", safeVer]];
    [[NSFileManager defaultManager] removeItemAtPath:dest error:nil];
    NSError *mvErr = nil;
    BOOL moved = [[NSFileManager defaultManager] moveItemAtPath:location.path toPath:dest error:&mvErr];
    if (!moved) {
        NSError *cpErr = nil;
        moved = [[NSFileManager defaultManager] copyItemAtPath:location.path toPath:dest error:&cpErr];
    }
    if (!moved) {
        [self finishDownloadFailed:@"Could not save the update file"];
        return;
    }
    [self downloadDidFinishAtURL:[NSURL fileURLWithPath:dest]];
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error {
    if (error && !self.downloadedFileURL && self.downloading) {
        [self finishDownloadFailed:error.localizedDescription.length ? error.localizedDescription : @"Download failed"];
    }
}

- (void)downloadDidFinishAtURL:(NSURL *)fileURL {
    self.downloading = NO;
    self.primaryBtn.enabled = YES;
    self.downloadedFileURL = fileURL;
    self.progressView.progress = 1.0;
    self.progressView.hidden = NO;
    self.statusLbl.text = @"Update downloaded. Tap Install Update to open it in your installer.";
    self.statusLbl.textColor = [ZENTheme silverHi];
    [self.primaryBtn setTitle:@"INSTALL UPDATE" forState:UIControlStateNormal];
    [self.downloadSession finishTasksAndInvalidate];
    self.downloadSession = nil;
}

- (void)finishDownloadFailed:(NSString *)message {
    self.downloading = NO;
    self.primaryBtn.enabled = YES;
    self.statusLbl.text = message.length ? message : @"Download failed";
    self.statusLbl.textColor = [ZENTheme danger];
    if (self.updateInfo.ipaURL) {
        [self.primaryBtn setTitle:(self.progressView.hidden ? @"DOWNLOAD UPDATE" : @"RETRY DOWNLOAD") forState:UIControlStateNormal];
    }
    [self.downloadSession finishTasksAndInvalidate];
    self.downloadSession = nil;
}

- (void)presentInstallerForFile:(NSURL *)fileURL {
    self.docController = [UIDocumentInteractionController interactionControllerWithURL:fileURL];
    self.docController.delegate = self;
    self.docController.name = fileURL.lastPathComponent;
    BOOL shown = [self.docController presentOptionsMenuFromRect:self.primaryBtn.frame inView:self.view animated:YES];
    if (!shown) {
        UIActivityViewController *av = [[UIActivityViewController alloc] initWithActivityItems:@[fileURL] applicationActivities:nil];
        av.popoverPresentationController.sourceView = self.primaryBtn;
        av.popoverPresentationController.sourceRect = self.primaryBtn.bounds;
        __weak typeof(self) ws = self;
        av.completionWithItemsHandler = ^(UIActivityType activityType, BOOL completed, NSArray *returnedItems, NSError *activityError) {
            if (!completed) return;
            dispatch_async(dispatch_get_main_queue(), ^{
                __strong typeof(ws) sv = ws;
                if (sv) [sv markHandled];
            });
        };
        [self presentViewController:av animated:YES completion:nil];
    }
}

- (UIViewController *)documentInteractionControllerViewControllerForPreview:(UIDocumentInteractionController *)controller {
    return self;
}

- (void)documentInteractionController:(UIDocumentInteractionController *)controller willBeginSendingToApplication:(NSString *)application {
    // Hand-off to the installer began; allow continuing once the user returns.
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [self markHandled];
    });
}

- (void)documentInteractionController:(UIDocumentInteractionController *)controller didEndSendingToApplication:(NSString *)application {
    [self markHandled];
}

- (void)openUpdatePage {
    NSURL *url = self.updateInfo.pageURL ?: self.updateInfo.ipaURL;
    if (!url) {
        self.statusLbl.text = @"No update link is available.";
        self.statusLbl.textColor = [ZENTheme danger];
        return;
    }
    __weak typeof(self) ws = self;
    [[UIApplication sharedApplication] openURL:url options:@{} completionHandler:^(BOOL success) {
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong typeof(ws) sv = ws;
            if (!sv) return;
            if (success) {
                sv.statusLbl.text = @"Update page opened in your browser.";
                sv.statusLbl.textColor = [ZENTheme silverHi];
                [sv markHandled];
            } else {
                sv.statusLbl.text = @"Could not open the update page.";
                sv.statusLbl.textColor = [ZENTheme danger];
            }
        });
    }];
}

- (void)markHandled {
    if (self.handled) return;
    self.handled = YES;
    self.primaryBtn.hidden = YES;
    self.pageBtn.hidden = YES;
    self.continueBtn.hidden = NO;
    self.statusLbl.text = @"Update handled. Continue to launch ZEN with the latest content.";
    self.statusLbl.textColor = [ZENTheme silverHi];
}

- (void)continueTapped {
    if (self.continued) return;
    self.continued = YES;
    [self.downloadTask cancel];
    [self.downloadSession invalidateAndCancel];
    self.downloadSession = nil;
    if (self.onContinue) self.onContinue();
}

@end
