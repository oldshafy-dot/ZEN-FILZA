//
//  ZENTheme.h
//  ZEN-FILZA
//
//  Pure Deep Black + Shiny Pure Silver + iOS-27-style Glass design system.
//  Reusable across future Shafay apps. UIKit / QuartzCore only, iOS 15+.
//

#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

#pragma mark - ZENStarfieldView

/// Cheap, static, premium silver-star field on transparent background.
/// One deterministic Core Graphics pass (no timers / no emitters).
/// Place over a black surface. Respects Reduce Motion (it is already static).
@interface ZENStarfieldView : UIView
/// Number of stars (default ~230). Values are clamped to a sane range.
@property (nonatomic, assign) NSInteger starCount;
/// 0..1 overall star brightness multiplier (default 1).
@property (nonatomic, assign) CGFloat brightness;
@end

#pragma mark - ZENMaterialView

/// Dark translucent glass container: system thin/ultra-thin material,
/// 1px silver hairline, soft inner top sheen, rounded corners and a
/// soft black/silver shadow. Add content as subviews normally.
@interface ZENMaterialView : UIView
@property (nonatomic, strong, readonly) UIVisualEffectView *effectView;
@property (nonatomic, assign, readonly) CGFloat cornerRadius;
- (instancetype)initWithRadius:(CGFloat)radius;
- (instancetype)initWithRadius:(CGFloat)radius style:(UIBlurEffectStyle)style NS_DESIGNATED_INITIALIZER;
- (instancetype)initWithFrame:(CGRect)frame NS_UNAVAILABLE;
- (instancetype)initWithCoder:(NSCoder *)coder NS_UNAVAILABLE;
@end

#pragma mark - ZENCardView

/// Matte dark-glass card: near-black translucent fill, silver hairline,
/// top sheen and soft shadow. Cheaper than ZENMaterialView (no blur).
@interface ZENCardView : UIView
- (instancetype)initWithRadius:(CGFloat)radius NS_DESIGNATED_INITIALIZER;
- (instancetype)initWithFrame:(CGRect)frame NS_UNAVAILABLE;
- (instancetype)initWithCoder:(NSCoder *)coder NS_UNAVAILABLE;
@end

#pragma mark - ZENTheme

@interface ZENTheme : NSObject

#pragma mark Theme mode (Dark default / Light silver-glass)
+ (BOOL)isLightMode;
+ (void)setLightMode:(BOOL)light;
/// Content color on top of a solid silver accent fill (flips with mode).
+ (UIColor *)onAccent;
/// Content color on the always-light silver gradient buttons (always dark ink).
+ (UIColor *)onSilverButton;
/// Blur style matching the current theme mode.
+ (UIBlurEffectStyle)materialBlurStyle;

#pragma mark Palette — blacks
+ (UIColor *)black00;   // #000000
+ (UIColor *)black05;   // #050608  app background
+ (UIColor *)black08;   // #080A10
+ (UIColor *)black12;   // #0C0F17  raised surfaces

#pragma mark Palette — silver scale
+ (UIColor *)silverHi;    // #F4F7FF glowing primary text
+ (UIColor *)silver;      // #D7DEEF primary silver / brand accent
+ (UIColor *)silverMid;   // #AEB9D2 secondary text
+ (UIColor *)silverMute;  // #8C98B5 muted / captions
+ (UIColor *)silverDim;   // silver at ~14% alpha (fills)

#pragma mark Palette — lines & glass fills
+ (UIColor *)hairline;       // white 0.12
+ (UIColor *)hairlineSoft;   // white 0.08
+ (UIColor *)hairlineStrong; // white 0.18
+ (UIColor *)glassFill;      // white 0.055
+ (UIColor *)glassFillHi;    // white 0.10

#pragma mark Palette — semantics (restrained)
+ (UIColor *)danger;      // muted red, destructive / locked / error only
+ (UIColor *)dangerDim;   // danger at 14%
+ (UIColor *)success;     // muted premium green
+ (UIColor *)successDim;
+ (UIColor *)warning;     // muted amber

#pragma mark Typography
+ (UIFont *)heroFont;        // 27 heavy, glowing title
+ (UIFont *)titleFont;       // 20 bold
+ (UIFont *)cardTitleFont;   // 15.5 black
+ (UIFont *)sectionFont;     // 11.5 heavy, tracked caps
+ (UIFont *)bodyFont;        // 14 medium
+ (UIFont *)bodyStrongFont;  // 14 semibold
+ (UIFont *)captionFont;     // 11 medium
+ (UIFont *)microFont;       // 9.5 bold
+ (UIFont *)monoFont:(CGFloat)size;
+ (UIFont *)monoBoldFont:(CGFloat)size;

#pragma mark Metrics
+ (CGFloat)radiusSmall;  // 14
+ (CGFloat)radiusCard;   // 18
+ (CGFloat)radiusLarge;  // 24
+ (CGFloat)radiusXL;      // 28
+ (CGFloat)space:(NSInteger)step; // 4pt grid

#pragma mark Materials / surfaces
+ (ZENMaterialView *)glassContainerWithRadius:(CGFloat)radius;
+ (ZENCardView *)matteCardWithRadius:(CGFloat)radius;
/// Applies glass card styling to an existing plain UIView (keeps hierarchy).
+ (void)applyGlassCardToView:(UIView *)view radius:(CGFloat)radius;
/// Applies matte card styling to an existing plain UIView.
+ (void)applyMatteCardToView:(UIView *)view radius:(CGFloat)radius;
/// Silver gradient primary button: white->#C9D2E6 gradient, black title, soft glow.
+ (void)applySilverPrimaryButton:(UIButton *)button;
+ (void)applySilverPrimaryButton:(UIButton *)button radius:(CGFloat)radius;
/// Translucent glass secondary button: silver hairline + silver title.
+ (void)applyGlassSecondaryButton:(UIButton *)button;
+ (void)applyGlassSecondaryButton:(UIButton *)button radius:(CGFloat)radius;
/// Frosted circle containing a template image.
+ (UIView *)frostedCircleWithDiameter:(CGFloat)diameter
                                image:(nullable UIImage *)image
                            imageSize:(CGFloat)imageSize
                                tint:(nullable UIColor *)tint;
/// Dark glass text field (padding, silver text, dark keyboard).
+ (void)styleTextField:(UITextField *)field;
+ (void)styleTextField:(UITextField *)field radius:(CGFloat)radius;
/// Dark glass search field with magnifier icon.
+ (void)styleSearchField:(UITextField *)field;
+ (void)styleSwitch:(UISwitch *)sw;
+ (void)styleSegmentedControl:(UISegmentedControl *)seg;
+ (void)styleActivityIndicator:(UIActivityIndicatorView *)indicator;

#pragma mark Text glow
+ (void)applyGlowToLabel:(UILabel *)label color:(nullable UIColor *)color radius:(CGFloat)radius;

#pragma mark Global appearance proxies
+ (void)applyGlobalAppearance;

@end

NS_ASSUME_NONNULL_END
