#import <UIKit/UIKit.h>
#import "ZENSecurity.h"

int main(int argc, char *argv[]) {
    ZENEnforceAntiTamper();
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, @"AppDelegate");
    }
}
