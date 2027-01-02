//
//  ZENTheme.m
//  ZEN-FILZA
//
//  Pure Deep Black + Shiny Pure Silver + Glass Material design system.
//

#import "ZENTheme.h"
#import <QuartzCore/QuartzCore.h>

static NSString *const kZENMaterialMarker = @"zen.material.bg";
static BOOL gZenLightMode = NO;

#pragma mark - Color helpers

static UIColor *ZENRGB(CGFloat r, CGFloat g, CGFloat b, CGFloat a) {
    return [UIColor colorWithRed:r/255.0 green:g/255.0 blue:b/255.0 alpha:a];
}

@implementation ZENTheme

+ (void)initialize {
    if (self == [ZENTheme class]) {
        NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
        if ([defaults objectForKey:@"zen_theme_light"] == nil) {
            // Dark is the permanent first-launch default.
            [defaults setBool:NO forKey:@"zen_theme_light"];
        }
        gZenLightMode = [defaults boolForKey:@"zen_theme_light"];
    }
}
+ (BOOL)isLightMode { return gZenLightMode; }
+ (void)setLightMode:(BOOL)light {
    gZenLightMode = light;
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    [defaults setBool:light forKey:@"zen_theme_light"];
    [defaults synchronize];
}

+ (UIColor *)onAccent {
    return gZenLightMode ? ZENRGB(255, 255, 255, 1) : ZENRGB(5, 6, 8, 1);
}
+ (UIColor *)onSilverButton { return ZENRGB(8, 10, 18, 1); }
+ (UIBlurEffectStyle)materialBlurStyle {
    return gZenLightMode ? UIBlurEffectStyleSystemUltraThinMaterialLight
                         : UIBlurEffectStyleSystemUltraThinMaterialDark;
}

#pragma mark Palette — blacks

+ (UIColor *)black00 { return gZenLightMode ? ZENRGB(255, 255, 255, 1) : ZENRGB(0, 0, 0, 1); }
+ (UIColor *)black05 { return gZenLightMode ? UIColor.whiteColor : ZENRGB(5, 6, 8, 1); }
+ (UIColor *)black08 { return gZenLightMode ? [UIColor colorWithWhite:0 alpha:0.045] : [UIColor colorWithWhite:1.0 alpha:0.045]; }
+ (UIColor *)black12 { return gZenLightMode ? [UIColor colorWithWhite:0 alpha:0.035] : [UIColor colorWithWhite:1.0 alpha:0.035]; }

#pragma mark Palette — silver

+ (UIColor *)silverHi   { return gZenLightMode ? ZENRGB(18, 18, 18, 1)  : ZENRGB(255, 255, 255, 1); }
+ (UIColor *)silver     { return gZenLightMode ? ZENRGB(55, 55, 55, 1)  : ZENRGB(228, 231, 235, 1); }
+ (UIColor *)silverMid  { return gZenLightMode ? ZENRGB(82, 82, 82, 1) : ZENRGB(195, 198, 202, 1); }
+ (UIColor *)silverMute { return gZenLightMode ? ZENRGB(115, 115, 115, 1) : ZENRGB(152, 155, 160, 1); }
+ (UIColor *)silverDim  { return [[self silver] colorWithAlphaComponent:0.14]; }

#pragma mark Palette — lines / fills

+ (UIColor *)hairline       { return gZenLightMode ? [UIColor colorWithWhite:0 alpha:0.10] : [UIColor colorWithWhite:1.0 alpha:0.12]; }
+ (UIColor *)hairlineSoft   { return gZenLightMode ? [UIColor colorWithWhite:0 alpha:0.06] : [UIColor colorWithWhite:1.0 alpha:0.07]; }
+ (UIColor *)hairlineStrong { return gZenLightMode ? [UIColor colorWithWhite:0 alpha:0.18] : [UIColor colorWithWhite:1.0 alpha:0.20]; }
+ (UIColor *)glassFill      { return gZenLightMode ? [UIColor colorWithWhite:0 alpha:0.045] : [UIColor colorWithWhite:1.0 alpha:0.055]; }
+ (UIColor *)glassFillHi    { return gZenLightMode ? [UIColor colorWithWhite:0 alpha:0.08]  : [UIColor colorWithWhite:1.0 alpha:0.10]; }

#pragma mark Palette — semantics

+ (UIColor *)danger    { return gZenLightMode ? ZENRGB(214, 59, 77, 1)  : ZENRGB(255, 84, 96, 1); }
+ (UIColor *)dangerDim { return [[self danger] colorWithAlphaComponent:0.14]; }
+ (UIColor *)success   { return gZenLightMode ? ZENRGB(24, 150, 102, 1) : ZENRGB(74, 222, 148, 1); }
+ (UIColor *)successDim{ return [[self success] colorWithAlphaComponent:0.14]; }
+ (UIColor *)warning   { return gZenLightMode ? ZENRGB(190, 124, 20, 1) : ZENRGB(255, 199, 102, 1); }

#pragma mark Typography

+ (UIFont *)heroFont       { return [UIFont systemFontOfSize:27 weight:UIFontWeightHeavy]; }
+ (UIFont *)titleFont      { return [UIFont systemFontOfSize:20 weight:UIFontWeightBold]; }
+ (UIFont *)cardTitleFont  { return [UIFont systemFontOfSize:15.5 weight:UIFontWeightBlack]; }
+ (UIFont *)sectionFont    { return [UIFont systemFontOfSize:11.5 weight:UIFontWeightHeavy]; }
+ (UIFont *)bodyFont       { return [UIFont systemFontOfSize:14 weight:UIFontWeightMedium]; }
+ (UIFont *)bodyStrongFont { return [UIFont systemFontOfSize:14 weight:UIFontWeightSemibold]; }
+ (UIFont *)captionFont    { return [UIFont systemFontOfSize:11 weight:UIFontWeightMedium]; }
+ (UIFont *)microFont      { return [UIFont systemFontOfSize:9.5 weight:UIFontWeightBold]; }
+ (UIFont *)monoFont:(CGFloat)size     { return [UIFont monospacedSystemFontOfSize:size weight:UIFontWeightRegular]; }
+ (UIFont *)monoBoldFont:(CGFloat)size { return [UIFont monospacedSystemFontOfSize:size weight:UIFontWeightBold]; }

#pragma mark Metrics

+ (CGFloat)radiusSmall { return 14.0; }
+ (CGFloat)radiusCard  { return 18.0; }
+ (CGFloat)radiusLarge { return 24.0; }
+ (CGFloat)radiusXL    { return 28.0; }
+ (CGFloat)space:(NSInteger)step { return 4.0 * (CGFloat)step; }

#pragma mark - Gradient image cache (silver buttons)

+ (UIImage *)zen_silverImageWithRadius:(CGFloat)radius highlighted:(BOOL)highlighted {
    static NSMutableDictionary<NSString *, UIImage *> *cache = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{ cache = [NSMutableDictionary dictionary]; });
    NSString *key = [NSString stringWithFormat:@"%.1f-%d", radius, highlighted];
    UIImage *cached = cache[key];
    if (cached) return cached;

    const CGFloat S = 64.0;
    CGFloat r = MIN(radius, S / 2.0 - 0.5);
    CGRect rect = CGRectMake(0, 0, S, S);
    UIGraphicsImageRenderer *renderer = [[UIGraphicsImageRenderer alloc] initWithBounds:rect];
    UIImage *img = [renderer imageWithActions:^(UIGraphicsImageRendererContext * _Nonnull ctx) {
        CGContextRef c = ctx.CGContext;
        UIBezierPath *path = [UIBezierPath bezierPathWithRoundedRect:rect cornerRadius:r];
        [path addClip];

        NSArray<UIColor *> *stops = highlighted
            ? @[ZENRGB(214, 221, 238, 1), ZENRGB(174, 185, 210, 1), ZENRGB(150, 162, 192, 1)]
            : @[ZENRGB(255, 255, 255, 1), ZENRGB(233, 238, 249, 1), ZENRGB(201, 210, 230, 1)];
        CGFloat locs[3] = {0.0, 0.48, 1.0};
        CGColorSpaceRef space = CGColorSpaceCreateDeviceRGB();
        NSMutableArray *cg = [NSMutableArray arrayWithCapacity:stops.count];
        for (UIColor *col in stops) [cg addObject:(id)col.CGColor];
        CGGradientRef grad = CGGradientCreateWithColors(space, (__bridge CFArrayRef)cg, locs);
        CGContextDrawLinearGradient(c, grad, CGPointMake(0, 0), CGPointMake(0, S), 0);
        CGGradientRelease(grad);
        CGColorSpaceRelease(space);

        // subtle top inner shine line (clipped to the rounded shape)
        CGContextSetStrokeColorWithColor(c, [UIColor colorWithWhite:1 alpha:0.9].CGColor);
        CGContextSetLineWidth(c, 1.4);
        CGContextBeginPath(c);
        CGContextMoveToPoint(c, 1.0, 1.2);
        CGContextAddLineToPoint(c, S - 1.0, 1.2);
        CGContextStrokePath(c);
    }];
    UIEdgeInsets caps = UIEdgeInsetsMake(radius, radius, radius, radius);
    UIImage *resizable = [img resizableImageWithCapInsets:caps resizingMode:UIImageResizingModeStretch];
    if (resizable) cache[key] = resizable;
    return resizable ?: img;
}

#pragma mark Buttons

+ (void)applySilverPrimaryButton:(UIButton *)button {
    [self applySilverPrimaryButton:button radius:16.0];
}

+ (void)applySilverPrimaryButton:(UIButton *)button radius:(CGFloat)radius {
    if (!button) return;
    button.backgroundColor = UIColor.clearColor;
    button.layer.cornerRadius = radius;
    button.layer.masksToBounds = NO;
    [button setBackgroundImage:[self zen_silverImageWithRadius:radius highlighted:NO] forState:UIControlStateNormal];
    [button setBackgroundImage:[self zen_silverImageWithRadius:radius highlighted:YES] forState:UIControlStateHighlighted];
    [button setTitleColor:[self onSilverButton] forState:UIControlStateNormal];
    [button setTitleColor:[self onSilverButton] forState:UIControlStateHighlighted];
    [button setTitleColor:[self silverMute] forState:UIControlStateDisabled];
    button.tintColor = [self onSilverButton];
    button.titleLabel.shadowColor = UIColor.clearColor;
    button.layer.borderWidth = 0;
    // soft white/silver glow
    button.layer.shadowColor = [UIColor colorWithWhite:1.0 alpha:0.30].CGColor;
    button.layer.shadowRadius = 14.0;
    button.layer.shadowOpacity = 0.55;
    button.layer.shadowOffset = CGSizeMake(0, 7);
}

+ (void)applyGlassSecondaryButton:(UIButton *)button {
    [self applyGlassSecondaryButton:button radius:14.0];
}

+ (void)applyGlassSecondaryButton:(UIButton *)button radius:(CGFloat)radius {
    if (!button) return;
    [button setBackgroundImage:nil forState:UIControlStateNormal];
    button.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.06];
    button.layer.cornerRadius = radius;
    button.layer.borderWidth = 1.0;
    button.layer.borderColor = [self hairline].CGColor;
    button.layer.masksToBounds = YES;
    button.layer.shadowOpacity = 0;
    [button setTitleColor:[self silver] forState:UIControlStateNormal];
    [button setTitleColor:[self silverHi] forState:UIControlStateHighlighted];
    button.tintColor = [self silver];
}

#pragma mark Fields / controls

+ (void)styleTextField:(UITextField *)field {
    [self styleTextField:field radius:12.0];
}

+ (void)styleTextField:(UITextField *)field radius:(CGFloat)radius {
    if (!field) return;
    field.backgroundColor = [self glassFill];
    field.textColor = [self silverHi];
    field.font = [self monoBoldFont:13.5];
    field.keyboardAppearance = UIKeyboardAppearanceDark;
    field.tintColor = [self silver];
    field.layer.cornerRadius = radius;
    field.layer.borderWidth = 1.0;
    field.layer.borderColor = [self hairline].CGColor;
    field.layer.masksToBounds = YES;
    if (!field.leftView) {
        UIView *pad = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 13, 1)];
        field.leftView = pad;
        field.leftViewMode = UITextFieldViewModeAlways;
    }
    if (field.placeholder.length) {
        field.attributedPlaceholder = [[NSAttributedString alloc] initWithString:field.placeholder
            attributes:@{NSForegroundColorAttributeName: [self silverMute],
                         NSFontAttributeName: [self monoFont:12.5]}];
    }
}

+ (void)styleSearchField:(UITextField *)field {
    if (!field) return;
    [self styleTextField:field radius:14.0];
    UIView *left = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 40, 1)];
    UIImageView *icon = [[UIImageView alloc] initWithImage:
        [[UIImage systemImageNamed:@"magnifyingglass"] imageWithRenderingMode:UIImageRenderingModeAlwaysTemplate]];
    icon.tintColor = [self silverMute];
    icon.contentMode = UIViewContentModeScaleAspectFit;
    icon.frame = CGRectMake(12, 0, 16, 16);
    icon.center = CGPointMake(20, 20);
    [left addSubview:icon];
    field.leftView = left;
    field.leftViewMode = UITextFieldViewModeAlways;
    field.clearButtonMode = UITextFieldViewModeWhileEditing;
    field.returnKeyType = UIReturnKeySearch;
}

+ (void)styleSwitch:(UISwitch *)sw {
    if (!sw) return;
    sw.onTintColor = [self silver];
    sw.tintColor = [self hairlineStrong];
    sw.thumbTintColor = [UIColor whiteColor];
    sw.backgroundColor = UIColor.clearColor;
}

+ (void)styleSegmentedControl:(UISegmentedControl *)seg {
    if (!seg) return;
    seg.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.06];
    seg.selectedSegmentTintColor = [self silver];
    seg.layer.cornerRadius = 11.0;
    seg.layer.masksToBounds = YES;
    [seg setTitleTextAttributes:@{
        NSForegroundColorAttributeName: [self silverMid],
        NSFontAttributeName: [UIFont systemFontOfSize:12 weight:UIFontWeightSemibold]
    } forState:UIControlStateNormal];
    [seg setTitleTextAttributes:@{
        NSForegroundColorAttributeName: [self onAccent],
        NSFontAttributeName: [UIFont systemFontOfSize:12 weight:UIFontWeightBold]
    } forState:UIControlStateSelected];
}

+ (void)styleActivityIndicator:(UIActivityIndicatorView *)indicator {
    if (!indicator) return;
    indicator.color = [self silver];
    indicator.tintColor = [self silver];
}

#pragma mark Frosted icon circle

+ (UIView *)frostedCircleWithDiameter:(CGFloat)diameter
                                image:(UIImage *)image
                            imageSize:(CGFloat)imageSize
                                tint:(UIColor *)tint {
    UIView *circle = [[UIView alloc] initWithFrame:CGRectMake(0, 0, diameter, diameter)];
    circle.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.07];
    circle.layer.cornerRadius = diameter / 2.0;
    circle.layer.borderWidth = 1.0;
    circle.layer.borderColor = [self hairline].CGColor;
    circle.layer.masksToBounds = YES;

    UIImageView *iv = [[UIImageView alloc] init];
    iv.translatesAutoresizingMaskIntoConstraints = NO;
    iv.contentMode = UIViewContentModeScaleAspectFit;
    if (image) {
        iv.image = [image imageWithRenderingMode:UIImageRenderingModeAlwaysTemplate];
        iv.tintColor = tint ?: [self silver];
    }
    [circle addSubview:iv];
    [NSLayoutConstraint activateConstraints:@[
        [iv.centerXAnchor constraintEqualToAnchor:circle.centerXAnchor],
        [iv.centerYAnchor constraintEqualToAnchor:circle.centerYAnchor],
        [iv.widthAnchor constraintEqualToConstant:imageSize],
        [iv.heightAnchor constraintEqualToConstant:imageSize]
    ]];
    return circle;
}

#pragma mark Glow

+ (void)applyGlowToLabel:(UILabel *)label color:(UIColor *)color radius:(CGFloat)radius {
    if (!label) return;
    label.layer.shadowColor = (color ?: [self silverHi]).CGColor;
    label.layer.shadowRadius = radius;
    label.layer.shadowOpacity = 0.55;
    label.layer.shadowOffset = CGSizeZero;
    label.layer.masksToBounds = NO;
}

#pragma mark Surfaces

+ (ZENMaterialView *)glassContainerWithRadius:(CGFloat)radius {
    return [[ZENMaterialView alloc] initWithRadius:radius];
}

+ (ZENCardView *)matteCardWithRadius:(CGFloat)radius {
    return [[ZENCardView alloc] initWithRadius:radius];
}

+ (void)applyGlassCardToView:(UIView *)view radius:(CGFloat)radius {
    if (!view) return;
    for (UIView *sub in [view.subviews copy]) {
        if ([sub.accessibilityIdentifier isEqualToString:kZENMaterialMarker]) {
            [sub removeFromSuperview];
        }
    }
    view.backgroundColor = UIColor.clearColor;
    view.layer.cornerRadius = radius;
    view.layer.borderWidth = 1.0;
    view.layer.borderColor = [self hairline].CGColor;

    UIVisualEffectView *ev = [[UIVisualEffectView alloc]
        initWithEffect:[UIBlurEffect effectWithStyle:[self materialBlurStyle]]];
    ev.accessibilityIdentifier = kZENMaterialMarker;
    ev.userInteractionEnabled = NO;
    ev.frame = view.bounds;
    ev.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    ev.layer.cornerRadius = radius;
    ev.clipsToBounds = YES;

    UIView *tint = [[UIView alloc] initWithFrame:ev.contentView.bounds];
    tint.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    tint.backgroundColor = gZenLightMode ? [UIColor colorWithWhite:0 alpha:0.04] : [UIColor colorWithWhite:1.0 alpha:0.05];
    tint.userInteractionEnabled = NO;
    [ev.contentView addSubview:tint];

    [view insertSubview:ev atIndex:0];

    if (!view.layer.masksToBounds) {
        view.layer.shadowColor = [UIColor blackColor].CGColor;
        view.layer.shadowOpacity = 0.45;
        view.layer.shadowRadius = 18.0;
        view.layer.shadowOffset = CGSizeMake(0, 10);
    }
}

+ (void)applyMatteCardToView:(UIView *)view radius:(CGFloat)radius {
    if (!view) return;
    view.backgroundColor = [[self black12] colorWithAlphaComponent:0.92];
    view.layer.cornerRadius = radius;
    view.layer.borderWidth = 1.0;
    view.layer.borderColor = [self hairline].CGColor;
    view.layer.masksToBounds = NO;
    view.layer.shadowColor = [UIColor blackColor].CGColor;
    view.layer.shadowOpacity = 0.40;
    view.layer.shadowRadius = 16.0;
    view.layer.shadowOffset = CGSizeMake(0, 8);
}

#pragma mark Global appearance

+ (void)applyGlobalAppearance {
    // Navigation bar (custom chrome in most screens, but keep system bars on-theme)
    UINavigationBarAppearance *nav = [[UINavigationBarAppearance alloc] init];
    [nav configureWithTransparentBackground];
    nav.backgroundColor = [UIColor colorWithWhite:0.02 alpha:0.82];
    nav.backgroundEffect = [UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemThinMaterialDark];
    nav.shadowColor = [self hairline];
    nav.titleTextAttributes = @{
        NSForegroundColorAttributeName: [self silverHi],
        NSFontAttributeName: [UIFont systemFontOfSize:16.5 weight:UIFontWeightBold]
    };
    nav.largeTitleTextAttributes = @{
        NSForegroundColorAttributeName: [self silverHi],
        NSFontAttributeName: [UIFont systemFontOfSize:30 weight:UIFontWeightHeavy]
    };
    UINavigationBar *bar = [UINavigationBar appearance];
    bar.standardAppearance = nav;
    bar.scrollEdgeAppearance = nav;
    bar.compactAppearance = nav;
    bar.tintColor = [self silver];
    bar.barStyle = UIBarStyleBlack;
    bar.translucent = YES;

    // NOTE: global tint is applied via window.tintColor in AppDelegate (safe
    // propagation to text fields / buttons), avoiding unsupported appearance
    // selectors. Only well-known UI_APPEARANCE_SELECTOR properties below.

    [UISwitch appearance].onTintColor = [self silver];
    [UISlider appearance].minimumTrackTintColor = [self silver];
    [UISlider appearance].maximumTrackTintColor = [self hairlineStrong];
    [UIPageControl appearance].pageIndicatorTintColor = [self hairlineStrong];
    [UIPageControl appearance].currentPageIndicatorTintColor = [self silver];
    [UIActivityIndicatorView appearance].color = [self silver];

    UISegmentedControl *seg = [UISegmentedControl appearance];
    seg.selectedSegmentTintColor = [self silver];
    [seg setTitleTextAttributes:@{NSForegroundColorAttributeName: [self silverMid]}
                       forState:UIControlStateNormal];
    [seg setTitleTextAttributes:@{NSForegroundColorAttributeName: [self onAccent]}
                       forState:UIControlStateSelected];

    [UITableView appearance].backgroundColor = UIColor.clearColor;
}

@end

#pragma mark - ZENStarfieldView

@interface ZENStarfieldView ()
@property (nonatomic, strong) CAGradientLayer *topGlow;
@end

@implementation ZENStarfieldView

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        _starCount = 230;
        _brightness = 1.0;
        self.backgroundColor = UIColor.clearColor;
        self.opaque = NO;
        self.userInteractionEnabled = NO;
        self.contentMode = UIViewContentModeRedraw;

        _topGlow = [CAGradientLayer layer];
        _topGlow.colors = @[
            (id)[UIColor colorWithRed:0.62 green:0.68 blue:0.86 alpha:0.10].CGColor,
            (id)[UIColor colorWithRed:0.40 green:0.46 blue:0.66 alpha:0.03].CGColor,
            (id)UIColor.clearColor.CGColor
        ];
        _topGlow.startPoint = CGPointMake(0.5, 0.0);
        _topGlow.endPoint = CGPointMake(0.5, 1.0);
        [self.layer addSublayer:_topGlow];
    }
    return self;
}

- (void)setStarCount:(NSInteger)starCount {
    _starCount = MAX(40, MIN(600, starCount));
    [self setNeedsDisplay];
}

- (void)setBrightness:(CGFloat)brightness {
    _brightness = MAX(0.2, MIN(1.5, brightness));
    [self setNeedsDisplay];
}

- (void)layoutSubviews {
    [super layoutSubviews];
    _topGlow.frame = CGRectMake(0, 0, self.bounds.size.width,
                                MAX(220, self.bounds.size.height * 0.42));
    [self setNeedsDisplay];
}

static void ZENStarCircle(CGContextRef c, CGFloat x, CGFloat y, CGFloat r) {
    CGContextFillEllipseInRect(c, CGRectMake(x - r, y - r, r * 2, r * 2));
}

static void ZENStarRadialGlow(CGContextRef c, CGFloat x, CGFloat y, CGFloat r, CGFloat alpha) {
    CGColorSpaceRef space = CGColorSpaceCreateDeviceRGB();
    CGFloat comps[8] = {1, 1, 1, alpha,   0.75, 0.80, 0.95, 0};
    CGFloat locs[2] = {0.0, 1.0};
    CGGradientRef g = CGGradientCreateWithColorComponents(space, comps, locs, 2);
    CGContextDrawRadialGradient(c, g, CGPointMake(x, y), 0, CGPointMake(x, y), r, 0);
    CGGradientRelease(g);
    CGColorSpaceRelease(space);
}

- (void)drawRect:(CGRect)rect {
    (void)rect;
    CGContextRef c = UIGraphicsGetCurrentContext();
    if (!c) return;
    CGRect b = self.bounds;
    if (b.size.width < 2 || b.size.height < 2) return;

    // Deterministic LCG so the field is stable across redraws / rotations.
    uint32_t seed = 0x5EED1234u;
    const uint32_t kA = 1103515245u;
    const uint32_t kC = 12345u;
    NSUInteger count = (NSUInteger)MAX(40, MIN(600, self.starCount));
    CGFloat bright = self.brightness;

    for (NSUInteger i = 0; i < count; i++) {
        seed = seed * kA + kC;
        CGFloat nx = (CGFloat)((seed >> 8) % 10000) / 10000.0;
        seed = seed * kA + kC;
        CGFloat ny = (CGFloat)((seed >> 8) % 10000) / 10000.0;
        seed = seed * kA + kC;
        CGFloat nr = (CGFloat)((seed >> 8) % 10000) / 10000.0;
        seed = seed * kA + kC;
        CGFloat na = (CGFloat)((seed >> 8) % 10000) / 10000.0;

        CGFloat x = nx * b.size.width;
        CGFloat y = ny * b.size.height;
        CGFloat r = 0.45 + nr * 1.25;
        CGFloat alpha = (0.14 + na * 0.66) * bright;

        UIColor *starColor;
        if (i % 7 == 0) {
            starColor = [UIColor colorWithRed:0.68 green:0.74 blue:0.88 alpha:MIN(1, alpha)];
        } else if (i % 13 == 0) {
            starColor = [UIColor colorWithRed:0.96 green:0.97 blue:1.0 alpha:MIN(1, alpha)];
        } else {
            starColor = [UIColor colorWithWhite:1.0 alpha:MIN(1, alpha)];
        }

        if (i % 19 == 0) {
            ZENStarRadialGlow(c, x, y, r * 7.0, 0.16 * bright);
        }

        CGContextSetFillColorWithColor(c, starColor.CGColor);
        ZENStarCircle(c, x, y, r);

        // A handful of premium 4-point flares.
        if (i % 41 == 0) {
            CGFloat len = r * 6.0;
            CGContextSetStrokeColorWithColor(c, [UIColor colorWithWhite:1 alpha:0.30 * bright].CGColor);
            CGContextSetLineWidth(c, 0.6);
            CGContextBeginPath(c);
            CGContextMoveToPoint(c, x - len, y); CGContextAddLineToPoint(c, x + len, y);
            CGContextMoveToPoint(c, x, y - len); CGContextAddLineToPoint(c, x, y + len);
            CGContextStrokePath(c);
        }
    }
}

@end

#pragma mark - ZENMaterialView

@implementation ZENMaterialView {
    CAGradientLayer *_sheen;
    UIView *_tint;
    UIView *_borderOverlay;
}

- (instancetype)initWithRadius:(CGFloat)radius {
    return [self initWithRadius:radius style:[ZENTheme materialBlurStyle]];
}

- (instancetype)initWithRadius:(CGFloat)radius style:(UIBlurEffectStyle)style {
    self = [super initWithFrame:CGRectZero];
    if (self) {
        _cornerRadius = radius;
        self.backgroundColor = UIColor.clearColor;
        self.userInteractionEnabled = YES;

        _effectView = [[UIVisualEffectView alloc] initWithEffect:[UIBlurEffect effectWithStyle:style]];
        _effectView.translatesAutoresizingMaskIntoConstraints = NO;
        _effectView.userInteractionEnabled = NO;
        _effectView.layer.cornerRadius = radius;
        _effectView.clipsToBounds = YES;
        [self addSubview:_effectView];

        _tint = [[UIView alloc] init];
        _tint.translatesAutoresizingMaskIntoConstraints = NO;
        _tint.userInteractionEnabled = NO;
        _tint.backgroundColor = gZenLightMode ? [UIColor colorWithWhite:0 alpha:0.04] : [UIColor colorWithWhite:1.0 alpha:0.05];
        [_effectView.contentView addSubview:_tint];

        _sheen = [CAGradientLayer layer];
        _sheen.colors = @[
            (id)[UIColor colorWithWhite:1.0 alpha:0.10].CGColor,
            (id)[UIColor colorWithWhite:1.0 alpha:0.02].CGColor,
            (id)UIColor.clearColor.CGColor
        ];
        _sheen.locations = @[@0.0, @0.35, @1.0];
        _sheen.startPoint = CGPointMake(0, 0);
        _sheen.endPoint = CGPointMake(0, 1);
        [_effectView.contentView.layer addSublayer:_sheen];

        [NSLayoutConstraint activateConstraints:@[
            [_effectView.topAnchor constraintEqualToAnchor:self.topAnchor],
            [_effectView.bottomAnchor constraintEqualToAnchor:self.bottomAnchor],
            [_effectView.leadingAnchor constraintEqualToAnchor:self.leadingAnchor],
            [_effectView.trailingAnchor constraintEqualToAnchor:self.trailingAnchor],
            [_tint.topAnchor constraintEqualToAnchor:_effectView.contentView.topAnchor],
            [_tint.bottomAnchor constraintEqualToAnchor:_effectView.contentView.bottomAnchor],
            [_tint.leadingAnchor constraintEqualToAnchor:_effectView.contentView.leadingAnchor],
            [_tint.trailingAnchor constraintEqualToAnchor:_effectView.contentView.trailingAnchor]
        ]];

        self.layer.cornerRadius = radius;
        self.layer.shadowColor = [UIColor blackColor].CGColor;
        self.layer.shadowOpacity = 0.45;
        self.layer.shadowRadius = 20.0;
        self.layer.shadowOffset = CGSizeMake(0, 12);
        self.layer.masksToBounds = NO;

        // Hairline overlay on top of the blur so the border stays crisp.
        _borderOverlay = [[UIView alloc] init];
        _borderOverlay.translatesAutoresizingMaskIntoConstraints = NO;
        _borderOverlay.userInteractionEnabled = NO;
        _borderOverlay.backgroundColor = UIColor.clearColor;
        _borderOverlay.layer.cornerRadius = radius;
        _borderOverlay.layer.borderWidth = 1.0;
        _borderOverlay.layer.borderColor = [ZENTheme hairline].CGColor;
        [self addSubview:_borderOverlay];
        [NSLayoutConstraint activateConstraints:@[
            [_borderOverlay.topAnchor constraintEqualToAnchor:self.topAnchor],
            [_borderOverlay.bottomAnchor constraintEqualToAnchor:self.bottomAnchor],
            [_borderOverlay.leadingAnchor constraintEqualToAnchor:self.leadingAnchor],
            [_borderOverlay.trailingAnchor constraintEqualToAnchor:self.trailingAnchor]
        ]];
    }
    return self;
}

- (void)layoutSubviews {
    [super layoutSubviews];
    CGFloat h = MIN(72.0, self.bounds.size.height * 0.55);
    _sheen.frame = CGRectMake(0, 0, self.bounds.size.width, h);
    [self bringSubviewToFront:_borderOverlay];
    self.layer.shadowPath = [UIBezierPath bezierPathWithRoundedRect:self.bounds
                                                       cornerRadius:_cornerRadius].CGPath;
}

- (instancetype)initWithFrame:(CGRect)frame {
    return [self initWithRadius:[ZENTheme radiusCard]];
}

@end

#pragma mark - ZENCardView

@implementation ZENCardView {
    CAGradientLayer *_sheen;
    UIView *_sheenView;
}

- (instancetype)initWithRadius:(CGFloat)radius {
    self = [super initWithFrame:CGRectZero];
    if (self) {
        self.backgroundColor = [[ZENTheme black12] colorWithAlphaComponent:0.92];
        self.layer.cornerRadius = radius;
        self.layer.borderWidth = 1.0;
        self.layer.borderColor = [ZENTheme hairline].CGColor;
        self.layer.masksToBounds = NO;
        self.layer.shadowColor = [UIColor blackColor].CGColor;
        self.layer.shadowOpacity = 0.40;
        self.layer.shadowRadius = 18.0;
        self.layer.shadowOffset = CGSizeMake(0, 10);

        _sheenView = [[UIView alloc] init];
        _sheenView.userInteractionEnabled = NO;
        _sheenView.backgroundColor = UIColor.clearColor;
        _sheenView.layer.masksToBounds = YES;
        _sheenView.layer.cornerRadius = radius;
        _sheen = [CAGradientLayer layer];
        _sheen.colors = @[
            (id)[UIColor colorWithWhite:1.0 alpha:0.07].CGColor,
            (id)UIColor.clearColor.CGColor
        ];
        _sheen.startPoint = CGPointMake(0, 0);
        _sheen.endPoint = CGPointMake(0, 1);
        [_sheenView.layer addSublayer:_sheen];
        [self addSubview:_sheenView];
        _sheenView.translatesAutoresizingMaskIntoConstraints = NO;
        [NSLayoutConstraint activateConstraints:@[
            [_sheenView.topAnchor constraintEqualToAnchor:self.topAnchor],
            [_sheenView.leadingAnchor constraintEqualToAnchor:self.leadingAnchor],
            [_sheenView.trailingAnchor constraintEqualToAnchor:self.trailingAnchor],
            [_sheenView.heightAnchor constraintEqualToConstant:64]
        ]];
    }
    return self;
}

- (void)layoutSubviews {
    [super layoutSubviews];
    _sheen.frame = _sheenView.bounds;
    self.layer.shadowPath = [UIBezierPath bezierPathWithRoundedRect:self.bounds
                                                       cornerRadius:self.layer.cornerRadius].CGPath;
}

- (instancetype)initWithFrame:(CGRect)frame {
    return [self initWithRadius:[ZENTheme radiusCard]];
}

@end
