package io.fyndae.origincorepatch;

import android.util.Log;

import java.lang.reflect.Method;

import io.github.libxposed.api.XposedInterface.ExceptionMode;
import io.github.libxposed.api.XposedInterface.Hooker;
import io.github.libxposed.api.XposedModule;

/**
 * Shared reflective class loading and protective method hooking helpers.
 */
final class HookUtil {
    private static final String TAG = ModuleEntry.TAG;

    private HookUtil() {}

    static Class<?> loadClass(ClassLoader cl, String name) {
        try {
            return cl.loadClass(name);
        } catch (Throwable t) {
            Log.w(TAG, "class not found: " + name, t);
            return null;
        }
    }

    static int hookAllByName(XposedModule module, Class<?> cls, String methodName, Hooker hooker) {
        if (cls == null) return 0;
        int count = 0;
        for (Method m : cls.getDeclaredMethods()) {
            if (!methodName.equals(m.getName())) continue;
            module.hook(m).setExceptionMode(ExceptionMode.PROTECTIVE).intercept(hooker);
            count++;
        }
        if (count == 0) {
            Log.w(TAG, "method not found: " + cls.getName() + "." + methodName);
        }
        return count;
    }
}
