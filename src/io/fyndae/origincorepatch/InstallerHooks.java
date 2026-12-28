package io.fyndae.origincorepatch;

import android.app.Application;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.view.View;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

import io.github.libxposed.api.XposedInterface.ExceptionMode;
import io.github.libxposed.api.XposedModule;

/**
 * Hooks com.android.packageinstaller while preserving the native OriginOS UI
 * (PackageInterceptActivity / NewInstallInstalling), disabling cloud risk
 * checks, virus engine scanning, scan animation delays, Vivo Account / lock
 * prompts, Quarantine Box, Super Guard guides, App Store ads, and local
 * sideload restrictions (VPN / 32-bit / restricted install flags).
 */
final class InstallerHooks {
    private static final String TAG = ModuleEntry.TAG;
    private static final Set<String> HOOKED_STRATEGIES = ConcurrentHashMap.newKeySet();

    private InstallerHooks() {}

    static void install(XposedModule module, ClassLoader cl) {
        int count = 0;

        Class<?> viewModelCls = HookUtil.loadClass(
                cl, "com.android.packageinstaller.vivo.viewmodel.InterceptViewModel");
        Class<?> callerInfoCls = HookUtil.loadClass(
                cl, "com.android.packageinstaller.vivo.model.CallerInfo");
        Class<?> apkBaseInfoCls = HookUtil.loadClass(
                cl, "com.android.packageinstaller.vivo.model.ApkBaseInfo");
        Class<?> settingsInfoCls = HookUtil.loadClass(
                cl, "com.android.packageinstaller.vivo.model.SettingsInfo");
        Class<?> interceptRespCls = HookUtil.loadClass(
                cl, "com.android.packageinstaller.vivo.model.InterceptServiceResponse");
        Class<?> virusInfoCls = HookUtil.loadClass(
                cl, "com.android.packageinstaller.vivo.model.VirusInfo");
        Class<?> liveDataCls = resolveFieldType(viewModelCls, "topPanelObserver");

        // 1. Pre-scan cloud repository (e.g. Lo1/c.h -> third-service/ready HTTP call + 2s timeout)
        count += hookPreScanRepository(module, viewModelCls, callerInfoCls, apkBaseInfoCls, liveDataCls);

        // 2. Dynamic + known strategy hooks (InterceptServiceStrategy + VirusScanStrategy)
        count += hookStrategyManager(
                module, cl, viewModelCls, callerInfoCls, apkBaseInfoCls,
                settingsInfoCls, interceptRespCls, virusInfoCls, liveDataCls);

        // 3. Remove scan checklist animations and artificial scan delays
        count += hookScanDelaysAndUi(module, cl);

        // 4. Bypass Vivo Account / fingerprint / lockscreen verification prompts before install
        count += hookAuthPrompts(module, cl);

        // 5. Remove local APK restriction blocks (invalid VPN, 32-bit WeChat, restrict flags)
        count += hookApkRestrictions(module, apkBaseInfoCls);

        // 6. Suppress Quarantine/Isolation Box, Super Guard guide dialogs, and App Store ads
        count += hookAdsAndGuards(module, cl);

        // 7. Defense in depth: stock v2 cloud check, DeveloperVerificationCompat, telemetry
        Class<?> vmV2 = HookUtil.loadClass(cl, "com.google.packageinstaller.v2.viewmodel.PackageInstallerViewModel");
        count += HookUtil.hookAllByName(module, vmV2, "startCloudCheckVirus", chain -> null);
        count += HookUtil.hookAllByName(module, vmV2, "verifyAntiFraudLabel", chain -> null);
        count += HookUtil.hookAllByName(module, vmV2, "updateAntiFraudConfig", chain -> null);

        Class<?> devVerif = HookUtil.loadClass(
                cl, "com.google.packageinstaller.v2.verification.DeveloperVerificationCompat");
        count += HookUtil.hookAllByName(module, devVerif, "isVerificationServiceEnabled", chain -> Boolean.FALSE);

        Class<?> tracker = HookUtil.loadClass(cl, "com.vivo.app.tracker.TrackerEvent");
        count += HookUtil.hookAllByName(module, tracker, "reportEvent", chain -> null);
        count += HookUtil.hookAllByName(module, tracker, "reportSingleEvent", chain -> null);
        count += HookUtil.hookAllByName(module, tracker, "reportTrackerEvent", chain -> null);

        Log.i(TAG, "InstallerHooks (OriginOS UI preserved) active, hooked=" + count);
    }

    private static int hookPreScanRepository(
            XposedModule module,
            Class<?> viewModelCls,
            Class<?> callerInfoCls,
            Class<?> apkBaseInfoCls,
            Class<?> liveDataCls) {
        Class<?> preScanCls = resolveFieldType(viewModelCls, "preScanRepository");
        if (preScanCls == null || callerInfoCls == null || apkBaseInfoCls == null) return 0;

        int count = 0;
        for (Method m : preScanCls.getDeclaredMethods()) {
            Class<?>[] params = m.getParameterTypes();
            if (params.length == 2
                    && params[0] == callerInfoCls
                    && params[1] == apkBaseInfoCls
                    && m.getReturnType() == void.class) {
                module.hook(m).setExceptionMode(ExceptionMode.PROTECTIVE).intercept(chain -> {
                    Object repo = chain.getThisObject();
                    Object ld = findFieldValueByType(repo, liveDataCls);
                    if (ld != null) {
                        postToLiveData(ld, 0);
                    }
                    return null;
                });
                count++;
            }
        }
        return count;
    }

    private static int hookStrategyManager(
            XposedModule module,
            ClassLoader cl,
            Class<?> viewModelCls,
            Class<?> callerInfoCls,
            Class<?> apkBaseInfoCls,
            Class<?> settingsInfoCls,
            Class<?> interceptRespCls,
            Class<?> virusInfoCls,
            Class<?> liveDataCls) {
        int count = 0;

        // Hook constructors of strategyManager (Lr1/i) so obfuscated strategy classes are discovered dynamically
        Class<?> managerCls = resolveFieldType(viewModelCls, "strategyManager");
        if (managerCls != null) {
            for (Constructor<?> ctor : managerCls.getDeclaredConstructors()) {
                module.hook(ctor).setExceptionMode(ExceptionMode.PROTECTIVE).intercept(chain -> {
                    Object res = chain.proceed();
                    hookStrategiesFromManager(
                            module, chain.getThisObject(), callerInfoCls, apkBaseInfoCls,
                            settingsInfoCls, interceptRespCls, virusInfoCls, liveDataCls);
                    return res;
                });
                count++;
            }
        }

        // Eager fallback for current known obfuscated classes in v12.4.2.4.0
        Class<?> knownIntercept = HookUtil.loadClass(cl, "r1.f");
        if (knownIntercept != null) {
            count += hookInterceptStrategyClass(
                    module, knownIntercept, callerInfoCls, apkBaseInfoCls,
                    settingsInfoCls, interceptRespCls, liveDataCls);
        }
        Class<?> knownVirus = HookUtil.loadClass(cl, "r1.k");
        if (knownVirus != null) {
            count += hookVirusStrategyClass(
                    module, knownVirus, callerInfoCls, apkBaseInfoCls,
                    settingsInfoCls, virusInfoCls, liveDataCls);
        }
        return count;
    }

    private static void hookStrategiesFromManager(
            XposedModule module,
            Object manager,
            Class<?> callerInfoCls,
            Class<?> apkBaseInfoCls,
            Class<?> settingsInfoCls,
            Class<?> interceptRespCls,
            Class<?> virusInfoCls,
            Class<?> liveDataCls) {
        if (manager == null) return;
        try {
            Object mapObj = findFieldValueByType(manager, Map.class);
            if (!(mapObj instanceof Map<?, ?> map)) return;
            Object s1 = map.get(1);
            if (s1 != null) {
                hookInterceptStrategyClass(
                        module, s1.getClass(), callerInfoCls, apkBaseInfoCls,
                        settingsInfoCls, interceptRespCls, liveDataCls);
            }
            Object s2 = map.get(2);
            if (s2 != null) {
                hookVirusStrategyClass(
                        module, s2.getClass(), callerInfoCls, apkBaseInfoCls,
                        settingsInfoCls, virusInfoCls, liveDataCls);
            }
        } catch (Throwable t) {
            Log.w(TAG, "hookStrategiesFromManager failed", t);
        }
    }

    private static int hookInterceptStrategyClass(
            XposedModule module,
            Class<?> strategyCls,
            Class<?> callerInfoCls,
            Class<?> apkBaseInfoCls,
            Class<?> settingsInfoCls,
            Class<?> interceptRespCls,
            Class<?> liveDataCls) {
        if (strategyCls == null || !HOOKED_STRATEGIES.add("1:" + strategyCls.getName())) return 0;
        Method runMethod = findStrategyRunMethod(strategyCls, callerInfoCls, apkBaseInfoCls, settingsInfoCls);
        if (runMethod == null) return 0;

        module.hook(runMethod).setExceptionMode(ExceptionMode.PROTECTIVE).intercept(chain -> {
            Object strategy = chain.getThisObject();
            Object resp = buildCleanInterceptResponse(strategy, interceptRespCls);
            Object ld = resolveStrategyLiveData(strategy, liveDataCls);
            if (ld != null && resp != null) {
                postToLiveData(ld, resp);
            }
            return null;
        });
        return 1;
    }

    private static int hookVirusStrategyClass(
            XposedModule module,
            Class<?> strategyCls,
            Class<?> callerInfoCls,
            Class<?> apkBaseInfoCls,
            Class<?> settingsInfoCls,
            Class<?> virusInfoCls,
            Class<?> liveDataCls) {
        if (strategyCls == null || !HOOKED_STRATEGIES.add("2:" + strategyCls.getName())) return 0;
        Method runMethod = findStrategyRunMethod(strategyCls, callerInfoCls, apkBaseInfoCls, settingsInfoCls);
        if (runMethod == null) return 0;

        module.hook(runMethod).setExceptionMode(ExceptionMode.PROTECTIVE).intercept(chain -> {
            Object strategy = chain.getThisObject();
            Object virusInfo = buildCleanVirusInfo(virusInfoCls);
            Object ld = resolveStrategyLiveData(strategy, liveDataCls);
            if (ld != null && virusInfo != null) {
                postToLiveData(ld, virusInfo);
            }
            return null;
        });
        return 1;
    }

    private static int hookScanDelaysAndUi(XposedModule module, ClassLoader cl) {
        int count = 0;
        Class<?> animCalc = HookUtil.loadClass(
                cl, "com.android.packageinstaller.vivo.view.RiskScanAnimatorCalculator");
        if (animCalc != null) {
            count += HookUtil.hookAllByName(module, animCalc, "tryStartScan", chain -> null);
            count += HookUtil.hookAllByName(module, animCalc, "startAnimator", chain -> null);
            count += HookUtil.hookAllByName(module, animCalc, "scheduleDelayedExecution", chain -> null);
            count += HookUtil.hookAllByName(module, animCalc, "delayExecution", chain -> {
                Object calc = chain.getThisObject();
                Object arg = chain.getArg(0);
                if (arg instanceof Runnable runnable) {
                    runDelayImmediately(calc, runnable);
                }
                return null;
            });
        }

        Class<?> riskHelper = HookUtil.loadClass(
                cl, "com.android.packageinstaller.vivo.view.RiskScanHelper");
        count += HookUtil.hookAllByName(module, riskHelper, "showRiskScan", chain -> null);
        count += HookUtil.hookAllByName(module, riskHelper, "progressUpdate", chain -> null);
        return count;
    }

    private static int hookAuthPrompts(XposedModule module, ClassLoader cl) {
        int count = 0;

        // PackageInterceptActivity extends LX0/d (AuthenticationActivity); its sole 0-arg boolean method is o()
        Class<?> interceptActivity = HookUtil.loadClass(
                cl, "com.android.packageinstaller.PackageInterceptActivity");
        if (interceptActivity != null) {
            Class<?> authBase = interceptActivity.getSuperclass();
            if (authBase != null && authBase != Object.class) {
                for (Method m : authBase.getDeclaredMethods()) {
                    if (m.getParameterCount() == 0
                            && m.getReturnType() == boolean.class
                            && !m.getName().startsWith("on")) {
                        module.hook(m).setExceptionMode(ExceptionMode.PROTECTIVE)
                                .intercept(chain -> Boolean.FALSE);
                        count++;
                    }
                }
            }
        }

        // AuthTypeSettingViewModel.getAuthType -> -1 (NONE)
        Class<?> authVm = HookUtil.loadClass(
                cl, "com.android.packageinstaller.vivo.viewmodel.AuthTypeSettingViewModel");
        count += HookUtil.hookAllByName(module, authVm, "getAuthType", chain -> -1);
        count += HookUtil.hookAllByName(module, authVm, "getServerAuthSwitch", chain -> Boolean.FALSE);
        count += HookUtil.hookAllByName(module, authVm, "getServerAccountSwitch", chain -> Boolean.FALSE);
        return count;
    }

    private static int hookApkRestrictions(XposedModule module, Class<?> apkBaseInfoCls) {
        if (apkBaseInfoCls == null) return 0;
        int count = 0;
        count += HookUtil.hookAllByName(module, apkBaseInfoCls, "isForbidInvalidVpnApk", chain -> Boolean.FALSE);
        count += HookUtil.hookAllByName(module, apkBaseInfoCls, "isWxOnlySupport32", chain -> Boolean.FALSE);
        count += HookUtil.hookAllByName(module, apkBaseInfoCls, "isRestrictInstall", chain -> Boolean.FALSE);
        count += HookUtil.hookAllByName(module, apkBaseInfoCls, "isTrustedApk", chain -> Boolean.TRUE);
        return count;
    }

    private static int hookAdsAndGuards(XposedModule module, ClassLoader cl) {
        int count = 0;

        Class<?> quarantineView = HookUtil.loadClass(
                cl, "com.android.packageinstaller.vivo.view.QuarantineView");
        count += HookUtil.hookAllByName(module, quarantineView, "isShowIsoBox", chain -> Boolean.FALSE);
        count += HookUtil.hookAllByName(module, quarantineView, "moveToIso", chain -> 0);
        count += HookUtil.hookAllByName(module, quarantineView, "shoDialogStyle", chain -> 0);
        count += HookUtil.hookAllByName(module, quarantineView, "createShowDialog", chain -> null);

        Class<?> superGuardCfg = HookUtil.loadClass(
                cl, "com.android.packageinstaller.vivo.model.SuperGuardGuideConfig");
        count += HookUtil.hookAllByName(module, superGuardCfg, "isConfigValid", chain -> Boolean.FALSE);
        count += HookUtil.hookAllByName(module, superGuardCfg, "getGuideEnable", chain -> Boolean.FALSE);
        count += HookUtil.hookAllByName(module, superGuardCfg, "getGuideShow", chain -> Boolean.FALSE);
        count += HookUtil.hookAllByName(module, superGuardCfg, "isGuideEnable", chain -> Boolean.FALSE);
        count += HookUtil.hookAllByName(module, superGuardCfg, "isGuideShow", chain -> Boolean.FALSE);

        Class<?> nativeAdvert = HookUtil.loadClass(
                cl, "com.android.packageinstaller.vivo.view.NativeAdvertView");
        count += HookUtil.hookAllByName(module, nativeAdvert, "setParams", chain -> {
            if (chain.getThisObject() instanceof View v) {
                v.setVisibility(View.GONE);
            }
            return null;
        });
        count += HookUtil.hookAllByName(module, nativeAdvert, "dealWithRecommendApps", chain -> null);
        count += HookUtil.hookAllByName(module, nativeAdvert, "dealWithHorizontalApps", chain -> null);
        count += HookUtil.hookAllByName(module, nativeAdvert, "loadRecommendAppViewHolder", chain -> null);

        Class<?> newInstalling = HookUtil.loadClass(cl, "com.android.packageinstaller.NewInstallInstalling");
        count += HookUtil.hookAllByName(module, newInstalling, "onCreate", chain -> {
            Object res = chain.proceed();
            hideInstallingExtras(chain.getThisObject(), nativeAdvert, superGuardCfg);
            return res;
        });
        return count;
    }

    private static void hideInstallingExtras(
            Object activity, Class<?> nativeAdvertCls, Class<?> superGuardCfgCls) {
        if (activity == null) return;
        try {
            if (superGuardCfgCls != null) {
                for (Field f : activity.getClass().getDeclaredFields()) {
                    if (f.getType() == superGuardCfgCls) {
                        f.setAccessible(true);
                        f.set(activity, null);
                    }
                }
            }
            if (nativeAdvertCls != null) {
                Object adv = findFieldValueByType(activity, nativeAdvertCls);
                if (adv instanceof View v) {
                    v.setVisibility(View.GONE);
                }
            }
        } catch (Throwable t) {
            Log.w(TAG, "hideInstallingExtras failed", t);
        }
    }

    private static void runDelayImmediately(Object calc, Runnable runnable) {
        try {
            if (calc != null) {
                Field executedField = calc.getClass().getDeclaredField("mIsExecuted");
                executedField.setAccessible(true);
                Object atomic = executedField.get(calc);
                if (atomic instanceof AtomicBoolean ab && !ab.compareAndSet(false, true)) {
                    return;
                }
                Field handlerField = calc.getClass().getDeclaredField("mMainHandler");
                handlerField.setAccessible(true);
                Object h = handlerField.get(calc);
                if (h instanceof Handler handler) {
                    handler.post(runnable);
                    return;
                }
            }
        } catch (Throwable ignored) {}

        if (Looper.myLooper() == Looper.getMainLooper()) {
            runnable.run();
        } else {
            new Handler(Looper.getMainLooper()).post(runnable);
        }
    }

    private static Object buildCleanInterceptResponse(Object strategy, Class<?> respCls) {
        if (respCls == null) return null;
        try {
            Object resp = findFieldValueByType(strategy, respCls);
            if (resp == null) {
                Constructor<?> ctor = respCls.getDeclaredConstructor(int.class);
                ctor.setAccessible(true);
                resp = ctor.newInstance(1);
            }
            invokeSetter(resp, "setServerType", int.class, 1);
            invokeSetter(resp, "setSafeLevel", int.class, 0);
            invokeSetter(resp, "setNoRisk", boolean.class, true);
            invokeSetter(resp, "setTimeOut", boolean.class, false);
            invokeSetter(resp, "setAuthenticationRequired", boolean.class, false);
            invokeSetter(resp, "setShowAuthPrompt", boolean.class, false);
            invokeSetter(resp, "setShowAuthInstallInfo", boolean.class, false);
            invokeSetter(resp, "setLocalNeedVerifyValue", boolean.class, false);
            invokeSetter(resp, "setRemoteNeedVerifyValue", boolean.class, false);
            invokeSetter(resp, "setLinkToAppStore", boolean.class, false);
            invokeSetter(resp, "setLinkAppstoreShow", boolean.class, false);
            invokeSetter(resp, "setNeedRequestRecApp", boolean.class, false);
            invokeSetter(resp, "setHideJumpButton", boolean.class, true);
            invokeSetter(resp, "setShowUnderstandRisk", boolean.class, false);
            invokeSetter(resp, "setShowUnderstandRiskForFraud", boolean.class, false);
            invokeSetter(resp, "setShowUnderstandRiskForManageRisk", boolean.class, false);
            Class<?> sgCls = HookUtil.loadClass(
                    respCls.getClassLoader(), "com.android.packageinstaller.vivo.model.SuperGuardGuideConfig");
            if (sgCls != null) {
                invokeSetter(resp, "setSuperGuardGuideConfig", sgCls, null);
            }
            return resp;
        } catch (Throwable t) {
            Log.w(TAG, "buildCleanInterceptResponse failed", t);
            return null;
        }
    }

    private static Object buildCleanVirusInfo(Class<?> virusInfoCls) {
        if (virusInfoCls == null) return null;
        try {
            Constructor<?> ctor = virusInfoCls.getDeclaredConstructor();
            ctor.setAccessible(true);
            Object info = ctor.newInstance();
            long now = System.currentTimeMillis();
            invokeSetter(info, "setVirusScanStatus", int.class, 1);
            invokeSetter(info, "setVirusScanStartTime", long.class, now);
            invokeSetter(info, "setVirusScanEndTime", long.class, now);
            invokeSetter(info, "setVirusDes", String.class, "");
            invokeSetter(info, "setInstallationForbidden", boolean.class, false);
            return info;
        } catch (Throwable t) {
            Log.w(TAG, "buildCleanVirusInfo failed", t);
            return null;
        }
    }

    private static Method findStrategyRunMethod(
            Class<?> strategyCls, Class<?> callerCls, Class<?> apkCls, Class<?> settingsCls) {
        if (callerCls == null || apkCls == null || settingsCls == null) return null;
        for (Method m : strategyCls.getDeclaredMethods()) {
            Class<?>[] p = m.getParameterTypes();
            if (p.length == 4
                    && p[0] == Application.class
                    && p[1] == callerCls
                    && p[2] == apkCls
                    && p[3] == settingsCls) {
                return m;
            }
        }
        return null;
    }

    private static Object resolveStrategyLiveData(Object strategy, Class<?> liveDataCls) {
        if (strategy == null) return null;
        if (liveDataCls != null) {
            Object val = findFieldValueByType(strategy, liveDataCls);
            if (val != null) return val;
        }
        try {
            for (Method m : strategy.getClass().getDeclaredMethods()) {
                if (m.getParameterCount() == 0 && liveDataCls != null && liveDataCls.isAssignableFrom(m.getReturnType())) {
                    m.setAccessible(true);
                    return m.invoke(strategy);
                }
            }
        } catch (Throwable ignored) {}
        return null;
    }

    private static void postToLiveData(Object liveData, Object value) {
        if (liveData == null) return;
        try {
            Method postMethod = findMethod(liveData.getClass(), "postValue", Object.class);
            if (postMethod == null) {
                // R8 name in packageinstaller's MutableLiveData (androidx.lifecycle.C): j=setValue, k=postValue
                postMethod = findMethod(liveData.getClass(), "k", Object.class);
            }
            if (postMethod != null) {
                postMethod.setAccessible(true);
                postMethod.invoke(liveData, value);
                return;
            }
            Method setMethod = findMethod(liveData.getClass(), "setValue", Object.class);
            if (setMethod == null) {
                setMethod = findMethod(liveData.getClass(), "j", Object.class);
            }
            if (setMethod != null) {
                final Method m = setMethod;
                m.setAccessible(true);
                Runnable r = () -> {
                    try {
                        m.invoke(liveData, value);
                    } catch (Throwable t) {
                        Log.w(TAG, "setValue failed", t);
                    }
                };
                if (Looper.myLooper() == Looper.getMainLooper()) {
                    r.run();
                } else {
                    new Handler(Looper.getMainLooper()).post(r);
                }
            }
        } catch (Throwable t) {
            Log.w(TAG, "postToLiveData failed", t);
        }
    }

    private static Class<?> resolveFieldType(Class<?> owner, String fieldName) {
        if (owner == null) return null;
        try {
            Field f = owner.getDeclaredField(fieldName);
            return f.getType();
        } catch (Throwable t) {
            Log.w(TAG, "resolveFieldType failed: " + owner.getName() + "." + fieldName, t);
            return null;
        }
    }

    private static Object findFieldValueByType(Object instance, Class<?> targetType) {
        if (instance == null || targetType == null) return null;
        for (Class<?> c = instance.getClass(); c != null && c != Object.class; c = c.getSuperclass()) {
            for (Field f : c.getDeclaredFields()) {
                if (targetType.isAssignableFrom(f.getType())) {
                    try {
                        f.setAccessible(true);
                        Object v = f.get(instance);
                        if (v != null) return v;
                    } catch (Throwable ignored) {}
                }
            }
        }
        return null;
    }

    private static Method findMethod(Class<?> cls, String name, Class<?>... params) {
        for (Class<?> c = cls; c != null && c != Object.class; c = c.getSuperclass()) {
            try {
                return c.getDeclaredMethod(name, params);
            } catch (NoSuchMethodException ignored) {}
        }
        return null;
    }

    private static void invokeSetter(Object target, String name, Class<?> paramType, Object val) {
        try {
            Method m = target.getClass().getMethod(name, paramType);
            m.invoke(target, val);
        } catch (Throwable ignored) {}
    }
}
