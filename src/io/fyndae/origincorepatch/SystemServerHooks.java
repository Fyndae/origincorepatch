package io.fyndae.origincorepatch;

import android.util.Log;

import io.github.libxposed.api.XposedModule;

/**
 * CorePatch and Vivo PMS restriction bypass hooks inside system_server.
 */
final class SystemServerHooks {
    private static final String TAG = ModuleEntry.TAG;

    private SystemServerHooks() {}

    static void install(XposedModule module, ClassLoader cl) {
        int count = 0;

        // 1. PackageManagerServiceUtils: downgrade + signature verification bypass
        Class<?> pmUtils = HookUtil.loadClass(cl, "com.android.server.pm.PackageManagerServiceUtils");
        count += HookUtil.hookAllByName(module, pmUtils, "checkDowngrade", chain -> null);
        count += HookUtil.hookAllByName(module, pmUtils, "isDowngradePermitted", chain -> Boolean.TRUE);
        count += HookUtil.hookAllByName(module, pmUtils, "canJoinSharedUserId", chain -> Boolean.TRUE);
        count += HookUtil.hookAllByName(module, pmUtils, "verifySignatures", chain -> {
            try {
                return chain.proceed();
            } catch (Throwable ignored) {
                return Boolean.FALSE;
            }
        });

        // 2. InstallPackageHelper: permission & system-signature matching bypass
        Class<?> installHelper = HookUtil.loadClass(cl, "com.android.server.pm.InstallPackageHelper");
        count += HookUtil.hookAllByName(module, installHelper, "doesSignatureMatchForPermissions", chain -> Boolean.TRUE);
        count += HookUtil.hookAllByName(module, installHelper, "needSignatureMatchToSystem", chain -> Boolean.FALSE);

        // 3. SigningDetails: prevent RuntimeException in ReconcilePackageUtils on diverged lineage
        Class<?> signingDetails = HookUtil.loadClass(cl, "android.content.pm.SigningDetails");
        count += HookUtil.hookAllByName(module, signingDetails, "mergeLineageWith", chain -> {
            try {
                return chain.proceed();
            } catch (Throwable ignored) {
                return chain.getThisObject();
            }
        });

        // 4. ApkSignatureVerifier & StrictJarVerifier: allow v1/modified APK digests
        Class<?> apkSigVerifier = HookUtil.loadClass(cl, "android.util.apk.ApkSignatureVerifier");
        count += HookUtil.hookAllByName(module, apkSigVerifier, "getMinimumSignatureSchemeVersionForTargetSdk", chain -> 1);

        Class<?> strictJarVerifier = HookUtil.loadClass(cl, "android.util.jar.StrictJarVerifier");
        count += HookUtil.hookAllByName(module, strictJarVerifier, "verifyMessageDigest", chain -> Boolean.TRUE);

        // 5. Vivo PMS restrictions (vivo-services.jar): ADB auth, blacklists, CoreAppsGuard
        Class<?> vivoPmsUtils = HookUtil.loadClass(cl, "com.android.server.pm.VivoPmsUtils");
        count += HookUtil.hookAllByName(module, vivoPmsUtils, "isNeedVerifyAdbInstall", chain -> Boolean.FALSE);
        count += HookUtil.hookAllByName(module, vivoPmsUtils, "checkInstallingApkIsShouldBeForbid", chain -> Boolean.FALSE);
        count += HookUtil.hookAllByName(module, vivoPmsUtils, "isNotSupportAdbUninstall", chain -> Boolean.FALSE);

        Class<?> vivoPmsImpl = HookUtil.loadClass(cl, "com.android.server.pm.VivoPmsImpl");
        count += HookUtil.hookAllByName(module, vivoPmsImpl, "isNeedVerifyAdbInstall", chain -> Boolean.FALSE);
        count += HookUtil.hookAllByName(module, vivoPmsImpl, "checkInstallingApkIsShouldBeForbid", chain -> null);
        count += HookUtil.hookAllByName(module, vivoPmsImpl, "interceptPackageWhenScan", chain -> Boolean.FALSE);
        count += HookUtil.hookAllByName(module, vivoPmsImpl, "isInstallRestriction", chain -> Boolean.FALSE);
        count += HookUtil.hookAllByName(module, vivoPmsImpl, "isAdbUnInstallNeedVerify", chain -> Boolean.FALSE);

        Log.i(TAG, "system_server hooks installed x" + count);
    }
}
