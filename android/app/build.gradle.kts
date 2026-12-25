import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.HexFormat
import java.util.Locale
import java.util.Properties

plugins {
    id("com.android.application")
}

/** Repository root: the Cargo workspace and the rootfs from `scripts/fetch-rootfs` are here. */
val repoRoot: Directory = rootProject.layout.projectDirectory.dir("..")

/** Both Zig builds use the local toolchain override before the environment and PATH. */
val zigExecutable = providers.fileContents(rootProject.layout.projectDirectory.file("local.properties"))
    .asText.orElse("")
    .map { text ->
        Properties().apply { load(text.reader()) }
            .getProperty("zig.path")?.trim()?.takeIf { it.isNotEmpty() }
    }
    .orElse(providers.environmentVariable("ZIG"))
    .orElse("zig")

/** The fetcher's pinned inventory is shared with release-sources. Listing it works offline. */
val rootfsAssets = providers.exec {
    commandLine(repoRoot.file("scripts/fetch-rootfs").asFile, "--assets")
}.standardOutput.asText.map { it.trim().lines() }

val alpineBranch = rootfsAssets.map { inventory ->
    val tarball = inventory.last().substringBefore(' ')
    val version = tarball.removePrefix("alpine-minirootfs-").substringBefore("-aarch64.")
    "v${version.substringBeforeLast('.')}"
}

android {
    namespace = "io.github.mthli.appine"

    compileSdk = 37
    ndkVersion = "29.0.14206865"

    defaultConfig {
        applicationId = "io.github.mthli.appine"
        minSdk = 30
        targetSdk = 37
        versionCode = 6
        versionName = "1.4.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        buildConfigField("String", "ALPINE_BRANCH", "\"${alpineBranch.get()}\"")
    }

    buildFeatures {
        buildConfig = true
    }

    buildTypes {
        debug {
            // Separate package ID so debug and release can be installed side by side
            applicationIdSuffix = ".debug"
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // Installed locally only: signed with the debug key
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    androidResources.noCompress += "tgz"

    packaging {
        // Native libraries (libappine.so and 16 KiB-aligned libappine_native_guest.so) are stored
        // uncompressed and page-aligned in the APK and mapped directly from it (libappine_native_guest.so
        // is launched in-place via `/system/bin/linker64 <apk>!/lib/arm64-v8a/libappine_native_guest.so`).
        jniLibs.useLegacyPackaging = false
    }

    lint {
        // A lint warning fails lint (CI runs lintDebug), as `-D warnings` fails clippy.
        warningsAsErrors = true
        // These follow what is published or dated outside the repository (newer libraries, AGP or
        // SDK levels, Play's target SDK deadlines, the Play SDK Index), so as errors they would fail
        // an unchanged tree; they stay in the report.
        informational += listOf(
            "GradleDependency",
            "AndroidGradlePluginVersion",
            "OldTargetApi",
            "ExpiringTargetSdkVersion",
            "OutdatedLibrary",
        )
    }
}

kotlin {
    compilerOptions {
        // A compiler warning fails the build, main and test sources alike.
        allWarningsAsErrors = true
    }
}

dependencies {
    implementation(libs.androidx.biometric)
    implementation(libs.androidx.browser)
    implementation(libs.androidx.core)
    implementation(libs.androidx.preference)
    implementation(libs.androidx.recyclerview)
    implementation(libs.androidx.webkit)
    implementation(libs.material)
    testImplementation(libs.junit4)
    androidTestImplementation(libs.androidx.runner)
    androidTestImplementation(libs.androidx.junit)
}

val rootfsAsset = tasks.register<RootfsAssetTask>("rootfsAsset") {
    inventory.set(rootfsAssets)
    val cache = repoRoot.dir("target/rootfs")
    sources.from(rootfsAssets.map { rows -> rows.map { cache.file(it.substringBefore(' ')) } })
    outputDir.set(layout.buildDirectory.dir("generated/rootfs/assets"))
}

val browserAsset = tasks.register<BrowserAssetTask>("browserAsset") {
    source.set(repoRoot.file("hosts/android/open-url.c"))
    zig.set(zigExecutable)
    outputDir.set(layout.buildDirectory.dir("generated/browser/assets"))
}

androidComponents {
    onVariants { variant ->
        val suffix = variant.name.replaceFirstChar(Char::uppercase)
        val buildRust = tasks.register<CargoNdkTask>("buildRust$suffix") {
            workspace.set(repoRoot)
            zig.set(zigExecutable)
            ndkDirectory.set(androidComponents.sdkComponents.ndkDirectory.map { it.asFile.path })
            when (variant.buildType) {
                "debug" -> cargoArgs.addAll("--profile", "release", "--features", "test-hooks,borrow-check")
                "release" -> cargoArgs.addAll("--profile", "android-release")
                else -> cargoArgs.addAll("--profile", "release")
            }
            outputDir.set(layout.buildDirectory.dir("generated/rust/${variant.name}/jniLibs"))
        }
        val buildNativeGuest = tasks.register<BuildNativeGuestTask>("buildNativeGuest$suffix") {
            sourceDir.set(repoRoot.dir("core/kernel/native_guest"))
            ndkDirectory.set(androidComponents.sdkComponents.ndkDirectory.map { it.asFile.path })
            outputDir.set(layout.buildDirectory.dir("generated/native-guest/${variant.name}/jniLibs"))
        }
        variant.sources.jniLibs?.addGeneratedSourceDirectory(buildRust, CargoNdkTask::outputDir)
        variant.sources.jniLibs?.addGeneratedSourceDirectory(buildNativeGuest, BuildNativeGuestTask::outputDir)
        variant.sources.assets?.addGeneratedSourceDirectory(rootfsAsset, RootfsAssetTask::outputDir)
        variant.sources.assets?.addGeneratedSourceDirectory(browserAsset, BrowserAssetTask::outputDir)
    }
}

/**
 * Builds the freestanding Bionic-free static-PIE ARM64 native guest helper
 * (`libappine_native_guest.so`) with 16 KiB ELF LOAD alignment and zero dynamic relocations.
 */
abstract class BuildNativeGuestTask : DefaultTask() {
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sourceDir: DirectoryProperty

    @get:Input
    abstract val ndkDirectory: Property<String>

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @get:Inject
    abstract val exec: ExecOperations

    @TaskAction
    fun build() {
        val src = sourceDir.get().asFile
        val outLibDir = File(outputDir.get().asFile, "arm64-v8a").apply { mkdirs() }
        val clangCmd = findClangCommand(File(ndkDirectory.get()))
        val outSo = File(outLibDir, "libappine_native_guest.so")
        exec.exec {
            commandLine(
                clangCmd + listOf(
                    "-O2",
                    "-nostdlib",
                    "-ffreestanding",
                    "-fno-builtin",
                    "-fno-stack-protector",
                    "-mno-outline-atomics",
                    "-fno-jump-tables",
                    "-fvisibility=hidden",
                    "-fPIE",
                    "-pie",
                    "-Wl,--no-dynamic-linker",
                    "-Wl,-Bsymbolic",
                    "-Wl,-z,max-page-size=16384",
                    "-Wl,--build-id=none",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    File(src, "guest.c").path,
                    File(src, "guest_asm.S").path,
                    "-o",
                    outSo.path,
                ),
            )
        }
        verifyNativeGuestElf(outSo)
    }

    private fun verifyNativeGuestElf(elfFile: File) {
        val bytes = elfFile.readBytes()
        if (bytes.size < 64) {
            throw GradleException("${elfFile.name}: truncated ELF64 header (${bytes.size} bytes)")
        }
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        if (bytes[0] != 0x7f.toByte() || bytes[1] != 'E'.code.toByte() ||
            bytes[2] != 'L'.code.toByte() || bytes[3] != 'F'.code.toByte()
        ) {
            throw GradleException("${elfFile.name}: invalid ELF magic")
        }
        if (bytes[4].toInt() != 2) {
            throw GradleException("${elfFile.name}: expected ELFCLASS64 (2), got ${bytes[4].toInt() and 0xff}")
        }
        if (bytes[5].toInt() != 1) {
            throw GradleException("${elfFile.name}: expected ELFDATA2LSB (1), got ${bytes[5].toInt() and 0xff}")
        }
        if (bytes[6].toInt() != 1) {
            throw GradleException("${elfFile.name}: expected EV_CURRENT (1), got ${bytes[6].toInt() and 0xff}")
        }
        val eType = buf.getShort(16).toInt() and 0xffff
        val eMachine = buf.getShort(18).toInt() and 0xffff
        val eVersion = buf.getInt(20)
        val ePhoff = buf.getLong(32)
        val ePhentsize = buf.getShort(54).toInt() and 0xffff
        val ePhnum = buf.getShort(56).toInt() and 0xffff
        if (eType != 3) {
            throw GradleException("${elfFile.name}: expected ET_DYN (3), got $eType")
        }
        if (eMachine != 183) {
            throw GradleException("${elfFile.name}: expected EM_AARCH64 (183), got $eMachine")
        }
        if (eVersion != 1) {
            throw GradleException("${elfFile.name}: expected ELF version 1, got $eVersion")
        }
        if (ePhentsize < 56 || ePhnum == 0 || ePhnum == 0xffff) {
            throw GradleException(
                "${elfFile.name}: invalid program header table (e_phentsize=$ePhentsize, e_phnum=$ePhnum)",
            )
        }
        val phTableSize = ePhnum.toLong() * ePhentsize.toLong()
        if (ePhoff < 0 || phTableSize < 0 || ePhoff > bytes.size.toLong() - phTableSize) {
            throw GradleException(
                "${elfFile.name}: program header table out of bounds (off=$ePhoff, size=$phTableSize, file=${bytes.size})",
            )
        }

        var loadCount = 0
        var hasDynamic = false
        var dynOffset = 0L
        var dynFilesz = 0L
        for (i in 0 until ePhnum) {
            val phOff = (ePhoff + i.toLong() * ePhentsize.toLong()).toInt()
            val pType = buf.getInt(phOff)
            when (pType) {
                3 -> throw GradleException("${elfFile.name}: must not contain PT_INTERP (phdr #$i)")
                1 -> {
                    loadCount++
                    val pAlign = buf.getLong(phOff + 48).toULong()
                    if (pAlign < 16384uL) {
                        throw GradleException(
                            "${elfFile.name}: PT_LOAD #$i has p_align=$pAlign (< 16384)",
                        )
                    }
                }
                2 -> {
                    hasDynamic = true
                    dynOffset = buf.getLong(phOff + 8)
                    dynFilesz = buf.getLong(phOff + 32)
                }
            }
        }
        if (loadCount == 0) {
            throw GradleException("${elfFile.name}: expected at least one PT_LOAD segment")
        }
        if (!hasDynamic) {
            throw GradleException("${elfFile.name}: missing PT_DYNAMIC segment (needed to verify DF_1_PIE)")
        }
        if (dynOffset < 0 || dynFilesz < 16 || dynOffset > bytes.size.toLong() - dynFilesz) {
            throw GradleException(
                "${elfFile.name}: PT_DYNAMIC out of bounds (off=$dynOffset, filesz=$dynFilesz, file=${bytes.size})",
            )
        }

        var flags1 = 0L
        var neededCount = 0
        var hasRela = false
        var relaSz: Long? = null
        var relaCount = 0L
        var hasRel = false
        var relSz: Long? = null
        var relCount = 0L
        var hasRelr = false
        var relrSz: Long? = null
        var hasJmpRel = false
        var pltRelSz: Long? = null
        var hasAndroidRel = false
        var androidRelSz: Long? = null
        var hasAndroidRela = false
        var androidRelaSz: Long? = null
        var hasAndroidRelr = false
        var androidRelrSz: Long? = null

        var pos = dynOffset
        val dynEnd = dynOffset + dynFilesz
        while (pos + 16 <= dynEnd) {
            val tag = buf.getLong(pos.toInt())
            val value = buf.getLong((pos + 8).toInt())
            pos += 16
            when (tag) {
                0L -> break // DT_NULL
                1L -> neededCount++ // DT_NEEDED
                2L -> pltRelSz = value // DT_PLTRELSZ
                7L -> hasRela = true // DT_RELA
                8L -> relaSz = value // DT_RELASZ
                17L -> hasRel = true // DT_REL
                18L -> relSz = value // DT_RELSZ
                23L -> hasJmpRel = true // DT_JMPREL
                35L -> relrSz = value // DT_RELRSZ
                36L -> hasRelr = true // DT_RELR
                0x6000000fL -> hasAndroidRel = true // DT_ANDROID_REL
                0x60000010L -> androidRelSz = value // DT_ANDROID_RELSZ
                0x60000011L -> hasAndroidRela = true // DT_ANDROID_RELA
                0x60000012L -> androidRelaSz = value // DT_ANDROID_RELASZ
                0x6fffe000L -> hasAndroidRelr = true // DT_ANDROID_RELR
                0x6fffe001L -> androidRelrSz = value // DT_ANDROID_RELRSZ
                0x6ffffff9L -> relaCount = value // DT_RELACOUNT
                0x6ffffffaL -> relCount = value // DT_RELCOUNT
                0x6ffffffbL -> flags1 = value // DT_FLAGS_1
            }
        }

        val df1Pie = 0x08000000L
        if ((flags1 and df1Pie) == 0L) {
            throw GradleException(
                "${elfFile.name}: missing DF_1_PIE in DT_FLAGS_1 (got 0x${flags1.toULong().toString(16)})",
            )
        }
        if (neededCount != 0) {
            throw GradleException("${elfFile.name}: expected 0 DT_NEEDED entries, found $neededCount")
        }
        val relocErrors = buildList {
            if ((relaSz != null && relaSz != 0L) || relaCount != 0L || (hasRela && relaSz == null)) {
                add("DT_RELA(sz=$relaSz, count=$relaCount)")
            }
            if ((relSz != null && relSz != 0L) || relCount != 0L || (hasRel && relSz == null)) {
                add("DT_REL(sz=$relSz, count=$relCount)")
            }
            if ((relrSz != null && relrSz != 0L) || (hasRelr && relrSz == null)) {
                add("DT_RELR(sz=$relrSz)")
            }
            if ((pltRelSz != null && pltRelSz != 0L) || (hasJmpRel && pltRelSz == null)) {
                add("DT_JMPREL(sz=$pltRelSz)")
            }
            if ((androidRelSz != null && androidRelSz != 0L) || (hasAndroidRel && androidRelSz == null)) {
                add("DT_ANDROID_REL(sz=$androidRelSz)")
            }
            if ((androidRelaSz != null && androidRelaSz != 0L) || (hasAndroidRela && androidRelaSz == null)) {
                add("DT_ANDROID_RELA(sz=$androidRelaSz)")
            }
            if ((androidRelrSz != null && androidRelrSz != 0L) || (hasAndroidRelr && androidRelrSz == null)) {
                add("DT_ANDROID_RELR(sz=$androidRelrSz)")
            }
        }
        if (relocErrors.isNotEmpty()) {
            throw GradleException(
                "${elfFile.name}: expected 0 dynamic relocations, found ${relocErrors.joinToString(", ")}",
            )
        }
    }

    private fun findClangCommand(ndkDir: File): List<String> {
        val osName = System.getProperty("os.name").lowercase(Locale.ROOT)
        val prebuiltDir = File(ndkDir, "toolchains/llvm/prebuilt")
        if (osName.contains("win")) {
            val binDir = File(prebuiltDir, "windows-x86_64/bin")
            val clangExe = File(binDir, "clang.exe")
            if (clangExe.isFile) {
                return listOf(clangExe.path, "--target=aarch64-linux-android30")
            }
            val clangCmd = File(binDir, "aarch64-linux-android30-clang.cmd")
            if (clangCmd.isFile) {
                return listOf(clangCmd.path)
            }
            throw GradleException(
                "Missing NDK clang compiler (clang.exe or aarch64-linux-android30-clang.cmd) under ${binDir.path}",
            )
        }
        val tags = when {
            osName.contains("mac") || osName.contains("darwin") ->
                listOf("darwin-arm64", "darwin-x86_64")
            else ->
                listOf("linux-x86_64", "linux-aarch64")
        }
        val clangName = "aarch64-linux-android30-clang"
        val clang = tags
            .map { File(prebuiltDir, "$it/bin/$clangName") }
            .firstOrNull { it.isFile }
            ?: throw GradleException(
                "Missing NDK clang compiler ($clangName) under ${prebuiltDir.path}",
            )
        return listOf(clang.path)
    }
}

/** A static Linux launcher: no guest curl, netcat, shell extensions or libc installation needed. */
abstract class BrowserAssetTask : DefaultTask() {
    @get:InputFile
    abstract val source: RegularFileProperty

    @get:Input
    abstract val zig: Property<String>

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @get:Inject
    abstract val exec: ExecOperations

    init {
        // Zig's compilation cache also tracks the compiler and its bundled musl sources.
        outputs.upToDateWhen { false }
    }

    @TaskAction
    fun build() {
        val out = outputDir.get().asFile.apply { mkdirs() }
        exec.exec {
            commandLine(zig.get(), "cc", "-target", "aarch64-linux-musl", "-static", "-O2", "-s",
                "-std=c11", "-Wall", "-Wextra", "-Werror", source.get().asFile.path,
                "-o", File(out, "appine-open-url").path)
        }
    }
}

/**
 * Builds libappine.so with cargo-ndk. Both APKs need an optimized interpreter.
 * The debug APK enables kernel test hooks and borrow checks for instrumentation.
 */
abstract class CargoNdkTask : DefaultTask() {
    @get:Internal
    abstract val workspace: DirectoryProperty

    @get:Input
    abstract val zig: Property<String>

    @get:Input
    abstract val ndkDirectory: Property<String>

    @get:Input
    abstract val cargoArgs: ListProperty<String>

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @get:Inject
    abstract val exec: ExecOperations

    init {
        // cargo does its own incremental builds
        outputs.upToDateWhen { false }
    }

    @TaskAction
    fun build() {
        val root = workspace.get().asFile
        exec.exec {
            workingDir = root
            executable = cargo()
            args(
                "ndk", "-t", "arm64-v8a", "--platform", "30",
                "-o", outputDir.get().asFile.path,
                "build", "-p", "appine-android",
            )
            args(cargoArgs.get())
            // Set both: with only one set, when the other one in the environment points at another
            // NDK (GitHub's runners preset ANDROID_NDK_ROOT), cargo-ndk warns, and which one it
            // uses depends on its order of precedence.
            environment("ANDROID_NDK_HOME", ndkDirectory.get())
            environment("ANDROID_NDK_ROOT", ndkDirectory.get())
            environment("ZIG", zig.get())
            environment("CARGO_TARGET_DIR", File(root, "target/android").path)
        }
    }

    /** The cargo under `~/.cargo/bin` when there is one, else the one in `PATH`. */
    private fun cargo(): String = File(System.getProperty("user.home"), ".cargo/bin/cargo")
        .takeIf { it.canExecute() }?.path ?: "cargo"
}

/**
 * Puts the rootfs tarball into the assets (imported on first start, the android/setup map), the
 * doas package (for the login account) as `doas.apk`, and bash's packages (the login shell of the
 * systems the app imports) under `bash/`, procps-ng with its libraries under `procps/`, and
 * bubblewrap with libcap under `bubblewrap/`, and the first-boot packages under `openrc/`.
 */
abstract class RootfsAssetTask : DefaultTask() {
    @get:Input
    abstract val inventory: ListProperty<String>

    @get:InputFiles
    abstract val sources: ConfigurableFileCollection

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    private fun verifiedBytes(source: File, expectedSha256: String): ByteArray {
        if (!source.isFile) throw GradleException("Missing ${source.name}. Run scripts/fetch-rootfs first.")
        val bytes = source.readBytes()
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        if (HexFormat.of().formatHex(digest) != expectedSha256) {
            throw GradleException("Checksum mismatch for ${source.name}. Run scripts/fetch-rootfs.")
        }
        return bytes
    }

    @TaskAction
    fun copy() {
        val files = sources.files.associateBy { it.name }
        val assets = mutableMapOf<String, ByteArray>()
        for (entry in inventory.get()) {
            val fields = entry.split(' ')
            val (name, sha256) = fields
            val bytes = verifiedBytes(files.getValue(name), sha256)
            for (dest in fields.drop(2)) {
                val path = if (dest.endsWith('/')) dest + name else dest
                assets[path] = bytes
            }
        }
        val out = outputDir.get().asFile
        out.deleteRecursively()
        for ((path, bytes) in assets) {
            val target = out.resolve(path)
            target.parentFile.mkdirs()
            target.writeBytes(bytes)
        }
    }
}
