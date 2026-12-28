package io.fyndae.origincorepatch;

import android.util.Log;

import io.github.libxposed.api.XposedModule;
import io.github.libxposed.api.XposedModuleInterface.ModuleLoadedParam;
import io.github.libxposed.api.XposedModuleInterface.PackageReadyParam;
import io.github.libxposed.api.XposedModuleInterface.SystemServerStartingParam;

/**
 * LSPosed module entry point dispatching hooks strictly to system_server and packageinstaller.
 */
public class ModuleEntry extends XposedModule {
    static final String TAG = "OriginCorePatch";
    private static final String PKG_INSTALLER = "com.android.packageinstaller";

    private volatile boolean systemServer;

    @Override
    public void onModuleLoaded(ModuleLoadedParam param) {
        String proc = param.getProcessName();
        systemServer = param.isSystemServer()
                || "system".equals(proc)
                || "android".equals(proc)
                || "system_server".equals(proc);
    }

    @Override
    public void onSystemServerStarting(SystemServerStartingParam param) {
        systemServer = true;
        try {
            SystemServerHooks.install(this, param.getClassLoader());
        } catch (Throwable t) {
            Log.e(TAG, "system_server hook install failed", t);
        }
    }

    @Override
    public void onPackageReady(PackageReadyParam param) {
        if (systemServer || !param.isFirstPackage()) return;
        if (PKG_INSTALLER.equals(param.getPackageName())) {
            try {
                InstallerHooks.install(this, param.getClassLoader());
            } catch (Throwable t) {
                Log.e(TAG, "packageinstaller hook install failed", t);
            }
        }
    }
}
