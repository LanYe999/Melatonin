#import <Foundation/Foundation.h>

#include <libjailbreak/libjailbreak.h>
#include <libjailbreak/jbserver_domains.h>
#include "common.h"


#define APP_PATH_PREFIX "/private/var/containers/Bundle/Application/"
#define NULL_UUID "00000000-0000-0000-0000-000000000000"

NSString *getAppBundlePathFromSpawnPath(const char *path)
{
    if (!path) return nil;

    char abspath[PATH_MAX];
    if (!realpath(path, abspath)) return nil;

    if (strncmp(abspath, APP_PATH_PREFIX, sizeof(APP_PATH_PREFIX) - 1) != 0)
        return nil;

    char *p1 = abspath + sizeof(APP_PATH_PREFIX) - 1;
    char *p2 = strchr(p1, '/');
    if (!p2) return nil;

    //is normal app or jailbroken app/daemon?
    if ((p2 - p1) != (sizeof(NULL_UUID) - 1))
        return nil;

    char *p = strstr(p2, ".app/");
    if (!p) return nil;

    p[sizeof(".app/") - 1] = '\0';

    return [NSString stringWithUTF8String:abspath];
}

// get main bundle identifier of app for (PlugIns's) executable path
NSString *getAppIdentifierFromPath(const char *path)
{
    if (!path) return nil;

    NSString *bundlePath = getAppBundlePathFromSpawnPath(path);
    if (!bundlePath) return nil;

    NSDictionary *appInfo = [NSDictionary dictionaryWithContentsOfFile:[NSString stringWithFormat:@"%@/Info.plist", bundlePath]];
    if (!appInfo) return nil;

    NSString *identifier = appInfo[@"CFBundleIdentifier"];
    if (!identifier) return nil;

    return identifier;
}

NSSet* builtinApps()
{
    static NSSet* apps = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        JBLogDebug("Initializing builtin apps set");
        apps = [NSSet setWithObjects:@"com.opa334.Dopamine-roothide", nil];
        NSString* customBundleId = [NSString stringWithContentsOfFile:JBROOT_PATH(@"/basebin/.AppIdentifier") encoding:NSUTF8StringEncoding error:nil];
        if(customBundleId && customBundleId.length > 0) {
            JBLogDebug("Added custom bundle identifier to builtin apps: %s", customBundleId.UTF8String);
            apps = [apps setByAddingObject:customBundleId];
        }
    });
    return apps;
}

bool isBlacklistedApp(const char* identifier)
{
    if(!identifier) return false;

    if([builtinApps() containsObject:@(identifier)]) return false;

    NSString* configFilePath = JBROOT_PATH(@"/var/mobile/Library/RootHide/RootHideConfig.plist");
    NSDictionary* roothideConfig = [NSDictionary dictionaryWithContentsOfFile:configFilePath];
    if(!roothideConfig) return false;

    NSDictionary* appconfig = roothideConfig[@"appconfig"];
    if(!appconfig) return false;

    NSNumber* blacklisted = appconfig[@(identifier)];
    if(!blacklisted) return false;

    return blacklisted.boolValue;
}

bool isBlacklistedPath(const char* path)
{
    if(!path) return false;
    NSString* identifier = getAppIdentifierFromPath(path);
    if(!identifier) return false;
    return isBlacklistedApp(identifier.UTF8String);
}

// Per-app 3-mode policy from RootHideConfig.plist "appmode" dict.
//   0 = normal   (inject, no hiding)
//   1 = mask     (inject + hide injected images)
//   2 = roothide (do not inject)
// Falls back to the legacy "appconfig" blacklist (true -> roothide) when the
// app has no explicit mode, so existing manager settings keep working.
int roothide_app_mode(const char* identifier)
{
    if(!identifier || !*identifier) return ROOTHIDE_APP_MODE_NORMAL;

    // builtin apps (the jailbreak's own) must never be injected
    if([builtinApps() containsObject:@(identifier)]) return ROOTHIDE_APP_MODE_ROOTHIDE;

    NSString* configFilePath = JBROOT_PATH(@"/var/mobile/Library/RootHide/RootHideConfig.plist");
    NSDictionary* roothideConfig = [NSDictionary dictionaryWithContentsOfFile:configFilePath];

    NSNumber* mode = roothideConfig[@"appmode"][@(identifier)];
    if(mode) {
        int v = mode.intValue;
        if(v >= ROOTHIDE_APP_MODE_NORMAL && v <= ROOTHIDE_APP_MODE_ROOTHIDE) return v;
        return ROOTHIDE_APP_MODE_NORMAL;
    }

    // backward compat: a legacy blacklist entry means "do not inject" = roothide
    NSNumber* blacklisted = roothideConfig[@"appconfig"][@(identifier)];
    if(blacklisted && blacklisted.boolValue) return ROOTHIDE_APP_MODE_ROOTHIDE;

    return ROOTHIDE_APP_MODE_NORMAL;
}

// Mode for an executable path. Non-app processes (no bundle id) default to
// normal so daemons keep their usual injection behaviour.
int roothide_app_mode_path(const char* path)
{
    if(!path) return ROOTHIDE_APP_MODE_NORMAL;
    NSString* identifier = getAppIdentifierFromPath(path);
    if(!identifier) return ROOTHIDE_APP_MODE_NORMAL;
    return roothide_app_mode(identifier.UTF8String);
}
