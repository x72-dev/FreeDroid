package com.freedroid.mobile

import android.content.Context
import android.os.Build
import java.io.File

/**
 * Manages the isolated Linux userspace (`proot` + Alpine rootfs) for FreeDroid.
 *
 * The sandbox directory lives under `filesDir/sandbox/` and ONLY bind-mounts the
 * active project workspace and session transcript directory when executing `bash`.
 * Android Keystore and `shared_prefs` are never mounted inside the proot rootfs.
 */
class ProotSandboxManager(private val context: Context) {

    val sandboxRoot: File = File(context.filesDir, "sandbox")
    val rootfsDir: File = File(sandboxRoot, "rootfs")
    val toolpacksDir: File = File(sandboxRoot, "toolpacks")
    val safSyncDir: File = File(sandboxRoot, "android_saf")
    val workspacesDir: File = File(context.filesDir, "workspaces")
    val freedroidHomeDir: File = File(context.filesDir, "freedroid_home")
    val prootTmpDir: File = File(context.cacheDir, "proot-tmp")

    val prootBinary: File
        get() = File(context.applicationInfo.nativeLibraryDir, "libproot.so")

    val prootLoaderBinary: File
        get() = File(context.applicationInfo.nativeLibraryDir, "libproot-loader.so")

    fun ensureDirectories() {
        sandboxRoot.mkdirs()
        rootfsDir.mkdirs()
        toolpacksDir.mkdirs()
        safSyncDir.mkdirs()
        workspacesDir.mkdirs()
        freedroidHomeDir.mkdirs()
        prootTmpDir.mkdirs()
    }

    /**
     * Check ABI compatibility and real extracted binaries (`bin/busybox` and `sbin/apk`)
     * instead of `bin/sh` (an absolute symlink that only resolves inside proot).
     */
    fun isProotReady(): Boolean =
        Build.SUPPORTED_ABIS.any { it == "arm64-v8a" } &&
            prootBinary.isFile &&
            prootBinary.canExecute() &&
            File(rootfsDir, "bin/busybox").isFile &&
            File(rootfsDir, "sbin/apk").isFile

    fun sandboxEnv(): Map<String, String> {
        ensureDirectories()
        val env = mutableMapOf(
            "FREEDROID_HOME" to freedroidHomeDir.absolutePath,
            "FREEDROID_TOOLPACKS_DIR" to toolpacksDir.absolutePath,
            "FREEDROID_SAF_SYNC_DIR" to safSyncDir.absolutePath,
            "FREEDROID_MOBILE_ANDROID" to "1",
            "FREEDROID_MOBILE_GUARD" to "0",
        )
        if (isProotReady()) {
            env["FREEDROID_PROOT_BIN"] = prootBinary.absolutePath
            env["FREEDROID_PROOT_ROOTFS"] = rootfsDir.absolutePath
            env["PROOT_TMP_DIR"] = prootTmpDir.absolutePath
            if (prootLoaderBinary.isFile) {
                env["PROOT_LOADER"] = prootLoaderBinary.absolutePath
            }
        }
        return env
    }
}
