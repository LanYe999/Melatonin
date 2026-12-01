// ref https://github.com/XsF1re/FlyJB-App

#import "BlacklistViewController.h"
#include "AppDelegate.h"
#import "AppInfo.h"

#include <sys/sysctl.h>

bool hasTrollstoreMarker(const char* path);
bool isRemovableBundlePath(const char* path);

@interface LSApplicationWorkspace : NSObject
+ (id)defaultWorkspace;
- (NSArray*)allApplications;
- (NSArray*)allInstalledApplications;
@end

#pragma mark - Mask health (per-app)

// Shows one Mask app's health, read from the jbserver-written telemetry
// (mask-status/<bundle>.json): whether Mask is actually working (in-app
// self-test), which hooks are installed, and which have fired.
@interface MaskStatusViewController : UITableViewController
- (instancetype)initWithApp:(NSString*)name bundle:(NSString*)bundle;
@end

@implementation MaskStatusViewController {
    NSString *_appName;
    NSString *_bundleId;
    NSArray *_sections;   // @[ @{ @"title":, @"rows":@[ @{@"k":,@"v":,@"tint":} ] } ]
}

- (instancetype)initWithApp:(NSString*)name bundle:(NSString*)bundle {
    if ((self = [super initWithStyle:UITableViewStyleInsetGrouped])) {
        _appName = name; _bundleId = bundle;
    }
    return self;
}

static NSDictionary* MRow(NSString* k, NSString* v, int tint) {
    return @{ @"k": k ?: @"", @"v": v ?: @"-", @"tint": @(tint) };   // tint: 0 neutral 1 good 2 bad
}

// Subtitle-style row (title on top, muted detail below) for long values like paths.
static NSDictionary* MSubRow(NSString* title, NSString* sub) {
    return @{ @"k": title ?: @"", @"v": sub ?: @"", @"tint": @0, @"sub": @YES };
}

// Collapse a jbroot-prefixed absolute path to a readable directory.
// /private/var/.../.jbroot-XXXX/usr/lib/TweakInject -> /usr/lib/TweakInject
// /usr/lib/systemhook-XXXX.dylib -> /usr/lib (already short)
static NSString* ShortDir(NSString* fullPath) {
    NSString* dir = [fullPath stringByDeletingLastPathComponent];
    NSRange jb = [dir rangeOfString:@".jbroot-"];
    if (jb.location != NSNotFound) {
        NSRange tail = NSMakeRange(jb.location, dir.length - jb.location);
        NSRange slash = [dir rangeOfString:@"/" options:0 range:tail];
        return (slash.location != NSNotFound) ? [dir substringFromIndex:slash.location] : @"/";
    }
    return dir;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = Localized(@"Mask");
    self.tableView.estimatedRowHeight = 44;
    self.tableView.rowHeight = UITableViewAutomaticDimension;

    NSDictionary *st = [AppDelegate maskStatusForBundle:_bundleId];
    NSMutableArray *secs = [NSMutableArray array];

    if (!st) {
        [secs addObject:@{ @"title": _appName ?: _bundleId, @"rows": @[
            MRow(Localized(@"Status"), Localized(@"Not reported yet"), 2),
            MRow(@"", Localized(@"Open this app once in Mask mode to collect its status."), 0) ]}];
        _sections = secs;
        [self.tableView reloadData];
        return;
    }

    BOOL ok = [st[@"ok"] boolValue];
    NSString *reported = @"-";
    if ([st[@"_reported"] isKindOfClass:NSDate.class]) {
        NSDateFormatter *df = [NSDateFormatter new];
        df.dateStyle = NSDateFormatterShortStyle; df.timeStyle = NSDateFormatterMediumStyle;
        reported = [df stringFromDate:st[@"_reported"]];
    }
    [secs addObject:@{ @"title": _appName ?: _bundleId, @"rows": @[
        MRow(Localized(@"Mask running"), ok ? Localized(@"Working") : Localized(@"Not working"), ok ? 1 : 2),
        MRow(Localized(@"Last report"), reported, 0) ]}];

    NSDictionary *stt = st[@"selftest"];
    int jbv = [stt[@"jb_regions_visible"] intValue];
    BOOL csd = [stt[@"cs_debugged"] boolValue];
    [secs addObject:@{ @"title": Localized(@"In-app self-test"), @"rows": @[
        MRow(Localized(@"Visible jb memory regions"), [NSString stringWithFormat:@"%d", jbv], jbv == 0 ? 1 : 2),
        MRow(@"CS_DEBUGGED", csd ? Localized(@"Exposed") : Localized(@"Scrubbed"), csd ? 2 : 1) ]}];

    NSDictionary *ih = st[@"imagehide"];
    NSMutableArray *ihRows = [NSMutableArray array];
    [ihRows addObject:MRow(Localized(@"Removed images"), [NSString stringWithFormat:@"%@", ih[@"removed"] ?: @0], 0)];
    NSArray *rlist = ih[@"removed_list"];
    if ([rlist isKindOfClass:NSArray.class]) {
        for (NSString *p in rlist) {
            if (![p isKindOfClass:NSString.class] || p.length == 0) continue;
            // filename on top, shortened parent dir below (subtitle style)
            [ihRows addObject:MSubRow(p.lastPathComponent, ShortDir(p))];
        }
    }
    [secs addObject:@{ @"title": Localized(@"Image removal"), @"rows": ihRows }];

    NSDictionary *hk = st[@"hooks"];
    NSArray *hookKeys = @[ @"vm_region_recurse_64", @"mach_vm_region_recurse", @"mach_vm_region",
                          @"vm_region_64", @"csops", @"csops_audittoken" ];
    NSMutableArray *hookRows = [NSMutableArray array];
    for (NSString *k in hookKeys) {
        BOOL on = [hk[k] boolValue];
        [hookRows addObject:MRow(k, on ? Localized(@"Installed") : Localized(@"Missing"), on ? 1 : 2)];
    }
    [secs addObject:@{ @"title": Localized(@"Hooks"), @"rows": hookRows }];

    NSDictionary *ht = st[@"hits"];
    [secs addObject:@{ @"title": Localized(@"Hits (fired)"), @"rows": @[
        MRow(Localized(@"Region (recurse)"), [NSString stringWithFormat:@"%@", ht[@"region_recurse"] ?: @0], 0),
        MRow(Localized(@"Region (flat)"),    [NSString stringWithFormat:@"%@", ht[@"region_flat"] ?: @0], 0),
        MRow(@"csops",                        [NSString stringWithFormat:@"%@", ht[@"csops"] ?: @0], 0) ]}];

    _sections = secs;
    [self.tableView reloadData];
}

- (NSInteger)numberOfSectionsInTableView:(UITableView*)t { return _sections.count; }
- (NSString*)tableView:(UITableView*)t titleForHeaderInSection:(NSInteger)s { return _sections[s][@"title"]; }
- (NSInteger)tableView:(UITableView*)t numberOfRowsInSection:(NSInteger)s { return [_sections[s][@"rows"] count]; }
- (UITableViewCell*)tableView:(UITableView*)t cellForRowAtIndexPath:(NSIndexPath*)ip {
    NSDictionary *r = _sections[ip.section][@"rows"][ip.row];
    BOOL sub = [r[@"sub"] boolValue];
    UITableViewCellStyle style = sub ? UITableViewCellStyleSubtitle : UITableViewCellStyleValue1;
    NSString *reuse = sub ? @"msub" : @"mcell";
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:style reuseIdentifier:reuse];
    cell.textLabel.text = r[@"k"];
    cell.textLabel.font = sub ? [UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightRegular]
                              : [UIFont systemFontOfSize:14];
    cell.textLabel.numberOfLines = 0;
    cell.textLabel.lineBreakMode = NSLineBreakByCharWrapping;
    cell.detailTextLabel.text = r[@"v"];
    cell.detailTextLabel.numberOfLines = 0;
    cell.detailTextLabel.lineBreakMode = NSLineBreakByCharWrapping;
    if (sub) {
        cell.detailTextLabel.font = [UIFont systemFontOfSize:12];
        cell.detailTextLabel.textColor = UIColor.secondaryLabelColor;
    } else {
        int tint = [r[@"tint"] intValue];
        cell.detailTextLabel.textColor = tint == 1 ? UIColor.systemGreenColor
                                       : tint == 2 ? UIColor.systemRedColor
                                                   : UIColor.secondaryLabelColor;
    }
    cell.selectionStyle = UITableViewCellSelectionStyleNone;
    return cell;
}
@end

@interface BlacklistViewController () {
    UISearchController *searchController;
    NSArray *applications;
    NSArray *appsArray;
    
    NSMutableArray* filteredApps;
    BOOL isFiltered;
    
    BOOL blacklistDisabled;
    BOOL spinlockFixApplied;
}

@end

@implementation BlacklistViewController

+ (instancetype)sharedInstance {
    static BlacklistViewController* sharedInstance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        sharedInstance = [[self alloc] init];
    });
    return sharedInstance;
}

-(void)searchBarSearchButtonClicked:(UISearchBar *)searchBar {
    [searchBar resignFirstResponder];
}
- (void)searchBarCancelButtonClicked:(UISearchBar *)searchBar {
    if(isFiltered) {
        self->appsArray = [self sortAppList:YES];
    }
    isFiltered = false;
    [self.tableView reloadData];
}

-(void)reloadSearch {
    NSString* searchText = searchController.searchBar.text;
    if(searchText.length == 0) {
        isFiltered = false;
    } else {
        isFiltered = true;
        filteredApps = [[NSMutableArray alloc] init];
        searchText = searchText.lowercaseString;
        for (RHMInstalledAppInfo* app in appsArray) {
            NSRange nameRange = [app.name.lowercaseString rangeOfString:searchText options:NSCaseInsensitiveSearch];
            NSRange bundleIdRange = [app.bundleIdentifier.lowercaseString rangeOfString:searchText options:NSCaseInsensitiveSearch];
            if(nameRange.location != NSNotFound || bundleIdRange.location != NSNotFound) {
                [filteredApps addObject:app];
            }
        }
    }
}

-(void)searchBar:(UISearchBar *)searchBar textDidChange:(NSString *)searchText {
    [self reloadSearch];
    [self.tableView reloadData];
}


- (void)viewDidLoad {
    [super viewDidLoad];
    self.navigationController.navigationBar.hidden = NO;
    self.tableView = [[UITableView alloc] initWithFrame:self.view.bounds style:UITableViewStyleInsetGrouped];
    self.tableView.tableFooterView = [[UIView alloc] init];
    
    [self setTitle:Localized(@"Blacklist")];
    
    self->blacklistDisabled = [[AppDelegate getDefaultsForKey:@"blacklistDisabled"] boolValue];
    self->spinlockFixApplied = [[AppDelegate getDefaultsForKey:@"spinlockFixApplied"] boolValue];
    
    isFiltered = false;
    
    searchController = [[UISearchController alloc] initWithSearchResultsController:nil];
    searchController.searchBar.delegate = self;
    searchController.searchBar.placeholder = Localized(@"name or identifier");
    searchController.searchBar.barTintColor = [UIColor whiteColor];
    searchController.searchBar.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleBottomMargin;
    self.navigationItem.searchController = searchController;
    self.navigationItem.hidesSearchBarWhenScrolling = NO;
    
    UIRefreshControl *refreshControl = [[UIRefreshControl alloc] init];
    refreshControl.tintColor = [UIColor grayColor];
    [refreshControl addTarget:self action:@selector(manualRefresh) forControlEvents:UIControlEventValueChanged];
    self.tableView.refreshControl = refreshControl;
    
    self->applications = [self updateData];
    self->appsArray = [self sortAppList:YES];
    
    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(autoRefresh)
                                          name:UIApplicationWillEnterForegroundNotification object:nil];
}

- (void)startRefresh:(BOOL)resort {
    [self.tableView.refreshControl beginRefreshing];
    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        NSArray* newData = [self updateData];
        dispatch_async(dispatch_get_main_queue(), ^{
            self->applications = newData;
            self->appsArray = [self sortAppList:resort];
            [self reloadSearch];
            [self.tableView reloadData];
            [self.tableView.refreshControl endRefreshing];
        });
    });
}

- (void)manualRefresh {
    [self startRefresh:YES];
}

- (void)autoRefresh {
    [self startRefresh:NO];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self.tableView.refreshControl beginRefreshing];
    [self.tableView.refreshControl endRefreshing];
}

- (NSArray*)sortAppList:(BOOL)sortWithStatus {
    NSArray *result = nil;
    
    if(sortWithStatus)
    {
        NSMutableDictionary* appconfig = [AppDelegate getDefaultsForKey:@"appconfig"];
        
        result = [applications sortedArrayUsingComparator:^NSComparisonResult(RHMInstalledAppInfo*app1, RHMInstalledAppInfo*app2) {

            BOOL enabled1 = [[appconfig objectForKey:app1.bundleIdentifier] boolValue];
            BOOL enabled2 = [[appconfig objectForKey:app2.bundleIdentifier] boolValue];
            
            if((enabled1&&!enabled2) || (!enabled1&&enabled2)) {
                return [@(enabled2) compare:@(enabled1)];
            }
            
            if(app1.isHiddenApp || app2.isHiddenApp) {
                return (enabled1&&enabled2) ? [@(app2.isHiddenApp) compare:@(app1.isHiddenApp)] : [@(app1.isHiddenApp) compare:@(app2.isHiddenApp)];
            }
            
            return [app1.name localizedStandardCompare:app2.name];
        }];
    }
    else
    {
        NSMutableArray *newapps = [NSMutableArray array];
        [applications enumerateObjectsUsingBlock:^(RHMInstalledAppInfo*newobj, NSUInteger idx, BOOL * _Nonnull stop) {
            __block BOOL hasBeenContained = NO;
            [self->appsArray enumerateObjectsUsingBlock:^(RHMInstalledAppInfo*obj, NSUInteger idx, BOOL * _Nonnull stop) {
                if ([obj.bundleIdentifier isEqualToString:newobj.bundleIdentifier]) {
                    hasBeenContained = YES;
                    *stop = YES;
                }
            }];
            if (!hasBeenContained) {
                [newapps addObject:newobj];
            }
        }];
        
        NSMutableArray *tmpArray = [NSMutableArray array];
        [self->appsArray enumerateObjectsUsingBlock:^(RHMInstalledAppInfo*obj, NSUInteger idx, BOOL * _Nonnull stop) {
            [applications enumerateObjectsUsingBlock:^(RHMInstalledAppInfo*newobj, NSUInteger idx, BOOL * _Nonnull stop) {
                if ([obj.bundleIdentifier isEqualToString:newobj.bundleIdentifier]) {
                    [tmpArray addObject:newobj];
                    *stop = YES;
                }
            }];
        }];

        [tmpArray addObjectsFromArray:newapps];
        result = tmpArray.copy;
    }
    
    return result;
}

- (NSArray*)updateData {
    NSMutableArray* applications = [NSMutableArray new];
    NSArray* allInstalledApplications = [LSApplicationWorkspace.defaultWorkspace allInstalledApplications];
    for(id proxy in allInstalledApplications)
    {
        RHMInstalledAppInfo* app = [RHMInstalledAppInfo appWithPrivateProxy:proxy];
        //if(!app.isHiddenApp && ([app.applicationType containsString:@"User"]))
        //some apps can be installed in trollstore but detect jailbreak
        if(!app.isHiddenApp
           && ![app.bundleIdentifier hasPrefix:@"com.apple."]
           && isRemovableBundlePath(app.bundleURL.path.fileSystemRepresentation))
        {
            [applications addObject:app];
        }
    }
    
    return applications;
}

#pragma mark - Table view data source

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    return 1;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    return isFiltered? filteredApps.count : appsArray.count;
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    return @"Applist";
}

- (nullable UIView *)tableView:(UITableView *)tableView viewForHeaderInSection:(NSInteger)section {
    return [[UIView alloc] init];
}
- (nullable UIView *)tableView:(UITableView *)tableView viewForFooterInSection:(NSInteger)section {
    return [[UIView alloc] init];
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];

    RHMInstalledAppInfo* app = isFiltered ? filteredApps[indexPath.row] : appsArray[indexPath.row];

    // Current per-app mode (same resolution as the cell's selector).
    NSInteger mode = 0;
    NSNumber* m = [[AppDelegate getDefaultsForKey:@"appmode"] objectForKey:app.bundleIdentifier];
    if (m) mode = m.intValue;
    else if ([[[AppDelegate getDefaultsForKey:@"appconfig"] objectForKey:app.bundleIdentifier] boolValue]) mode = 2;

    // Only Mask apps have health telemetry; tap opens it.
    if (mode == 1) {
        MaskStatusViewController *vc = [[MaskStatusViewController alloc] initWithApp:app.name bundle:app.bundleIdentifier];
        [self.navigationController pushViewController:vc animated:YES];
    }
}

- (UIImage *)imageWithImage:(UIImage *)image scaledToSize:(CGSize)newSize {
    UIGraphicsBeginImageContextWithOptions(newSize, NO, 0.0);
    [image drawInRect:CGRectMake(0, 0, newSize.width, newSize.height)];
    UIImage *newImage = UIGraphicsGetImageFromCurrentImageContext();
    UIGraphicsEndImageContext();
    return newImage;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"Cell"];
    
    RHMInstalledAppInfo* app = isFiltered? filteredApps[indexPath.row] : appsArray[indexPath.row];
    
    UIImage *image = app.icon;
    cell.imageView.image = [self imageWithImage:image scaledToSize:CGSizeMake(40, 40)];
    
    cell.textLabel.text = app.name;
    cell.detailTextLabel.text = app.bundleIdentifier;
    
    // Per-app 3-mode selector: Normal / Mask / RootHide
    UISegmentedControl *modeControl = [[UISegmentedControl alloc] initWithItems:@[
        Localized(@"Normal"), Localized(@"Mask"), Localized(@"RootHide")]];
    modeControl.frame = CGRectMake(0, 0, 210, 30);

    NSInteger sel = 0; // default Normal
    NSNumber* m = [[AppDelegate getDefaultsForKey:@"appmode"] objectForKey:app.bundleIdentifier];
    if (m) {
        sel = m.intValue;
    } else {
        // backward compat: a legacy blacklist entry means RootHide mode
        if ([[[AppDelegate getDefaultsForKey:@"appconfig"] objectForKey:app.bundleIdentifier] boolValue])
            sel = 2;
    }
    if (sel < 0 || sel > 2) sel = 0;
    modeControl.selectedSegmentIndex = sel;
    [modeControl addTarget:self action:@selector(modeChanged:) forControlEvents:UIControlEventValueChanged];

    if(blacklistDisabled) {
        modeControl.selectedSegmentIndex = 0;
    }

    cell.accessoryView = modeControl;
    
    UILongPressGestureRecognizer *gest = [[UILongPressGestureRecognizer alloc]
                                          initWithTarget:self action:@selector(cellLongPress:)];
    [cell.contentView addGestureRecognizer:gest];
    gest.view.tag = indexPath.row | indexPath.section<<32;
    gest.minimumPressDuration = 1;
    
    return cell;
}

- (void)cellLongPress:(UIGestureRecognizer *)recognizer
{
    if (recognizer.state == UIGestureRecognizerStateBegan)
    {
        long tag = recognizer.view.tag;
        NSIndexPath* indexPath = [NSIndexPath indexPathForRow:tag&0xFFFFFFFF inSection:tag>>32];
        
        RHMInstalledAppInfo* app = isFiltered? filteredApps[indexPath.row] : appsArray[indexPath.row];
        
        if(hasTrollstoreMarker(app.bundleURL.path.fileSystemRepresentation)) return;
        
        UIAlertController* appMenuAlert = [UIAlertController alertControllerWithTitle:app.name?:@"" message:app.bundleIdentifier?:@"" preferredStyle:UIAlertControllerStyleActionSheet];
        
        UIAlertAction* cleanAction = [UIAlertAction actionWithTitle:Localized(@"Clear App Data") style:UIAlertActionStyleDefault handler:^(UIAlertAction* action)
        {
            void killAllForBundle(const char* bundlePath);
            killAllForBundle(app.bundleURL.path.UTF8String);
            
            NSString* error = nil;
            if(geteuid()==0 && getegid()==0) {
                NSString* clearAppData(RHMInstalledAppInfo* app);
                error = clearAppData(app);
            } else {
                NSString* RootUserClearAppData(RHMInstalledAppInfo* app);
                error = RootUserClearAppData(app);
            }
            if(error) {
                [AppDelegate showMessage:error title:Localized(@"Error")];
            } else {
                [AppDelegate showMessage:@"" title:Localized(@"Cleaned up")];
            }
        }];
        [appMenuAlert addAction:cleanAction];
        
        UIAlertAction* cancelAction = [UIAlertAction actionWithTitle:Localized(@"Cancel") style:UIAlertActionStyleCancel handler:^(UIAlertAction* action)
        {
        }];
        [appMenuAlert addAction:cancelAction];
        
        //fix crashing on ipad
        appMenuAlert.popoverPresentationController.sourceView = recognizer.view;
        appMenuAlert.popoverPresentationController.sourceRect = recognizer.view.bounds;
        
        [AppDelegate showAlert:appMenuAlert];
    }
}

- (void)modeChanged:(id)sender {
    UISegmentedControl *seg = (UISegmentedControl *)sender;

    CGPoint pos = [seg convertPoint:seg.bounds.origin toView:self.tableView];
    NSIndexPath *indexPath = [self.tableView indexPathForRowAtPoint:pos];

    RHMInstalledAppInfo* app = isFiltered? filteredApps[indexPath.row] : appsArray[indexPath.row];

    NSInteger mode = seg.selectedSegmentIndex; // 0=Normal 1=Mask 2=RootHide

    if(blacklistDisabled)
    {
        seg.selectedSegmentIndex = 0;

        NSString* msg = Localized(@"Blacklist is not supported in current environment.");
        if([NSFileManager.defaultManager fileExistsAtPath:jbroot(@"/.bootstrapped")]
           || [NSFileManager.defaultManager fileExistsAtPath:jbroot(@"/.thebootstrapped")])
        {
            msg = Localized(@"Apps are blacklisted by default in current environment, just disable tweaks for this app in the AppList of Bootstrap.");
        }

        [AppDelegate showMessage:msg title:@""];

        return;
    }


    if([NSFileManager.defaultManager fileExistsAtPath:jbroot(@"/.thebootstrapped")])
    {
        if([NSFileManager.defaultManager fileExistsAtPath:[app.bundleURL.path stringByAppendingString:@"/../.appbackup"]]
           || [NSFileManager.defaultManager fileExistsAtPath:[app.bundleURL.path stringByAppendingPathExtension:@"appbackup"]]
           || [NSFileManager.defaultManager fileExistsAtPath:[app.bundleURL.path stringByAppendingPathComponent:@".jbroot"]])
        {
            [AppDelegate showMessage:Localized(@"This app is tweaked by Bootstrap, please disable tweak for it in the AppList of Bootstrap first.") title:@""];
            seg.selectedSegmentIndex = 0;
            return;
        }
    }

    static bool iOS15Arm64e = false;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        if(NSProcessInfo.processInfo.operatingSystemVersion.majorVersion==15)
        {
            cpu_subtype_t cpusubtype = 0;
            size_t len = sizeof(cpusubtype);
            sysctlbyname("hw.cpusubtype", &cpusubtype, &len, NULL, 0);
            iOS15Arm64e = (cpusubtype & ~CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E;
        }
    });

    // RootHide mode disables the app extension on iOS15 A12+ (same caveat as the
    // old blacklist switch).
    if(iOS15Arm64e && spinlockFixApplied && mode == 2)
    {
        static BOOL Alerted = NO;
        if(!Alerted) {
            Alerted = YES;
            [AppDelegate showMessage:Localized(@"\nFor iOS15 A12+ devices:\n\nthe blacklisted app will have its app extension disabled, and may cause a spinlock panic when the app is running in the foreground/background.\n\nYou can first try disabling tweak injection for this app in Choicy, and only blacklist the app if it doesn't work.") title:Localized(@"Warning")];
        }
    }

    // Write the 3-mode value. getDefaultsForKey returns an IMMUTABLE dict (read
    // from the plist), so take a mutableCopy before mutating.
    NSMutableDictionary* appmode = [[AppDelegate getDefaultsForKey:@"appmode"] mutableCopy];
    if(!appmode) appmode = [[NSMutableDictionary alloc] init];
    [appmode setObject:@(mode) forKey:app.bundleIdentifier];
    [AppDelegate setDefaults:appmode forKey:@"appmode"];

    // Keep the legacy "appconfig" blacklist in sync (RootHide mode == blacklisted),
    // so other components that still read appconfig stay consistent.
    NSMutableDictionary* appconfig = [[AppDelegate getDefaultsForKey:@"appconfig"] mutableCopy];
    if(!appconfig) appconfig = [[NSMutableDictionary alloc] init];
    [appconfig setObject:@(mode == 2) forKey:app.bundleIdentifier];
    [AppDelegate setDefaults:appconfig forKey:@"appconfig"];

    void killAllForBundle(const char* bundlePath);
    killAllForBundle(app.bundleURL.path.UTF8String);

}
@end
