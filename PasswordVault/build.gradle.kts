// SPDX-License-Identifier: GPL-3.0-only
// Password Vault – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
// Password Vault • Jonathan Jackson. Reproducible, offline Android SDK build.
plugins { base }
val sdk = providers.environmentVariable("ANDROID_HOME").orElse(providers.environmentVariable("ANDROID_SDK_ROOT"))
val gradleHome = gradle.gradleHomeDir ?: error("Gradle installation not available")
tasks.register<Exec>("assembleRelease") {
    group = "build"
    description = "Compile Kotlin, package Android resources, create DEX, align and sign the release APK."
    workingDir = rootDir
    environment("PV_GRADLE_HOME", gradleHome.absolutePath)
    if (sdk.isPresent) environment("ANDROID_HOME", sdk.get())
    commandLine("bash", "build-release.sh", "release")
}
tasks.register<Exec>("test") {
    group = "verification"
    description = "Run password generation and cryptography tests on the JVM."
    workingDir = rootDir
    environment("PV_GRADLE_HOME", gradleHome.absolutePath)
    if (sdk.isPresent) environment("ANDROID_HOME", sdk.get())
    commandLine("bash", "build-release.sh", "test")
}
tasks.named("assemble") { dependsOn("assembleRelease") }
tasks.named("check") { dependsOn("test") }
tasks.register<Exec>("assembleDeviceTests") {
    group = "verification"
    description = "Build the separately signed Android device smoke instrumentation."
    workingDir = rootDir
    environment("PV_GRADLE_HOME",gradleHome.absolutePath)
    if(sdk.isPresent)environment("ANDROID_HOME",sdk.get())
    commandLine("bash","build-device-tests.sh")
}
