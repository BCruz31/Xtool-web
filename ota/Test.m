#import <UIKit/UIKit.h>
@interface TestDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic,strong) UIWindow *window;
@end
@implementation TestDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options {
 self.window=[[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
 UIViewController *vc=[UIViewController new];
 vc.view.backgroundColor=UIColor.systemBackgroundColor;
 UILabel *label=[UILabel new]; label.translatesAutoresizingMaskIntoConstraints=NO;
 label.text=@"XTool Test\nNative iOS application"; label.numberOfLines=0; label.textAlignment=NSTextAlignmentCenter;
 [vc.view addSubview:label];
 [NSLayoutConstraint activateConstraints:@[[label.centerXAnchor constraintEqualToAnchor:vc.view.centerXAnchor],[label.centerYAnchor constraintEqualToAnchor:vc.view.centerYAnchor]]];
 self.window.rootViewController=vc; [self.window makeKeyAndVisible]; return YES;
}
@end
int main(int argc,char **argv){ @autoreleasepool { return UIApplicationMain(argc,argv,nil,NSStringFromClass(TestDelegate.class)); } }
