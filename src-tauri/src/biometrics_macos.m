/*
 * Copyright (C) 2026 David Byers dba Byers Brands
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

#import <LocalAuthentication/LocalAuthentication.h>
#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#include <stdlib.h>
#include <string.h>

void free_biometric_error_string(char* ptr) {
    if (ptr != NULL) {
        free(ptr);
    }
}

static int evaluate_la_policy(
    LAPolicy policy,
    NSString *reason,
    NSString **error_msg_out,
    NSInteger *error_code_out
) {
    LAContext *context = [[LAContext alloc] init];
    NSError *canEvalError = nil;
    if (![context canEvaluatePolicy:policy error:&canEvalError]) {
        if (error_code_out != NULL) {
            *error_code_out = canEvalError != nil ? canEvalError.code : LAErrorBiometryNotAvailable;
        }
        if (error_msg_out != NULL) {
            *error_msg_out = canEvalError != nil
                ? [canEvalError localizedDescription]
                : @"Biometric authentication is not available on this device";
        }
        return -1;
    }

    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block BOOL authSuccess = NO;
    __block NSString *authErrorMsg = nil;
    __block NSInteger authErrorCode = 0;

    [context evaluatePolicy:policy
            localizedReason:reason
                      reply:^(BOOL success, NSError * _Nullable evalError) {
        authSuccess = success;
        if (evalError != nil) {
            authErrorMsg = [evalError localizedDescription];
            authErrorCode = evalError.code;
        }
        dispatch_semaphore_signal(sem);
    }];

    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);

    if (authSuccess) {
        if (error_code_out != NULL) {
            *error_code_out = 0;
        }
        return 0;
    }

    if (error_code_out != NULL) {
        *error_code_out = authErrorCode;
    }
    if (error_msg_out != NULL) {
        *error_msg_out = authErrorMsg != nil ? authErrorMsg : @"Biometric authentication failed";
    }
    return -1;
}

int verify_biometric_auth_macos(const char* reason_str, char** error_out, int* error_code_out) {
    @autoreleasepool {
        NSString *reason = (reason_str != NULL && strlen(reason_str) > 0)
            ? [NSString stringWithUTF8String:reason_str]
            : @"Authenticate with Touch ID";

        NSString *bioErrorMsg = nil;
        NSInteger bioErrorCode = 0;

        // First try strict biometrics (Touch ID / Apple Watch).
        if (evaluate_la_policy(
                LAPolicyDeviceOwnerAuthenticationWithBiometrics,
                reason,
                &bioErrorMsg,
                &bioErrorCode) == 0) {
            if (error_code_out != NULL) {
                *error_code_out = 0;
            }
            return 0;
        }

        // Respect explicit user/system cancellation without re-prompting.
        if (bioErrorCode == LAErrorUserCancel ||
            bioErrorCode == LAErrorSystemCancel ||
            bioErrorCode == LAErrorAppCancel) {
            if (error_code_out != NULL) {
                *error_code_out = (int)bioErrorCode;
            }
            if (error_out != NULL) {
                NSString *desc = bioErrorMsg != nil ? bioErrorMsg : @"Biometric authentication was cancelled";
                *error_out = strdup([desc UTF8String]);
            }
            return -1;
        }

        // If Touch ID is unavailable, not enrolled, locked out, or user selected
        // password fallback (e.g. clamshell mode or ad-hoc .app rebuild), fall over
        // to LAPolicyDeviceOwnerAuthentication (Touch ID + macOS user password).
        NSString *fallbackErrorMsg = nil;
        NSInteger fallbackErrorCode = 0;
        if (evaluate_la_policy(
                LAPolicyDeviceOwnerAuthentication,
                reason,
                &fallbackErrorMsg,
                &fallbackErrorCode) == 0) {
            if (error_code_out != NULL) {
                *error_code_out = 0;
            }
            return 0;
        }

        NSInteger reportedCode = fallbackErrorCode != 0 ? fallbackErrorCode : bioErrorCode;
        NSString *reportedMsg = fallbackErrorMsg != nil
            ? fallbackErrorMsg
            : (bioErrorMsg != nil ? bioErrorMsg : @"Biometric authentication failed");

        if (error_code_out != NULL) {
            *error_code_out = (int)reportedCode;
        }
        if (error_out != NULL) {
            *error_out = strdup([reportedMsg UTF8String]);
        }
        return -1;
    }
}

typedef void (*sleep_callback_t)(void);

void register_macos_sleep_observer(sleep_callback_t callback) {
    if (callback == NULL) {
        return;
    }
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSNotificationCenter *workspaceCenter = [[NSWorkspace sharedWorkspace] notificationCenter];
        NSArray<NSNotificationName> *notifications = @[
            NSWorkspaceWillSleepNotification,
            NSWorkspaceScreensDidSleepNotification,
            NSWorkspaceSessionDidResignActiveNotification
        ];
        for (NSNotificationName name in notifications) {
            [workspaceCenter addObserverForName:name
                                         object:nil
                                          queue:nil
                                     usingBlock:^(NSNotification * _Nonnull note) {
                (void)note;
                callback();
            }];
        }
    });
}

void activate_macos_app_foreground(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
            [[NSRunningApplication currentApplication]
                activateWithOptions:(NSApplicationActivateAllWindows | NSApplicationActivateIgnoringOtherApps)];
            [NSApp activateIgnoringOtherApps:YES];
        }
    });
}
