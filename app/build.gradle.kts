import java.util.Properties

plugins {
    id("com.android.application")
}

val keystorePropertiesFile = rootProject.file("keystore.properties")
val keystoreProperties = Properties().apply {
    if (keystorePropertiesFile.exists()) {
        keystorePropertiesFile.inputStream().use { load(it) }
    }
}

fun signingValue(env: String, property: String): String? =
    providers.environmentVariable(env).orNull
        ?: providers.gradleProperty(env).orNull
        ?: providers.gradleProperty(property).orNull
        ?: keystoreProperties[property] as String?

val signingMaterial: Map<String, String>? = run {
    val store = signingValue("KYAUTH_KEYSTORE", "storeFile")
    val storePassword = signingValue("KYAUTH_STORE_PASSWORD", "storePassword")
    val alias = signingValue("KYAUTH_KEY_ALIAS", "keyAlias")
    val keyPassword = signingValue("KYAUTH_KEY_PASSWORD", "keyPassword")
    if (store != null && storePassword != null && alias != null && keyPassword != null) {
        mapOf("storeFile" to store, "storePassword" to storePassword, "keyAlias" to alias, "keyPassword" to keyPassword)
    } else {
        null
    }
}

// Display names and defaults from ky-ui's generated brand-build files.
// Brand is independent of distribution channel (owner decision, 2026-12-10):
// krotri ships Krotri Auth (play, github, fdroid); ky ships KyAuth (github, fdroid).
// Refresh from ky-ui:
//   `node <ky-ui>/scripts/brand.mjs > app/brand-build.json`
//   `KY_BRAND=krotri node <ky-ui>/scripts/brand.mjs > app/brand-build-krotri.json`
@Suppress("UNCHECKED_CAST")
fun loadBrand(fileName: String): Map<String, Any> = groovy.json.JsonSlurper().parseText(
    providers.fileContents(layout.projectDirectory.file(fileName)).asText.get(),
) as Map<String, Any>

fun safeBrandText(value: String, label: String): String = value.also {
    // Used verbatim in XML resources and Kotlin source, so refuse anything needing escaping.
    // U+00A0 keeps "Ky Technologies" on one line; it needs no escaping.
    require(Regex("""[\p{L}\p{N} \u00A0.,\-]+""").matches(it)) { "$label needs escaping: $it" }
}

@Suppress("UNCHECKED_CAST")
fun brandProduct(brand: Map<String, Any>, product: String, key: String = "name"): String {
    val products = brand["products"] as Map<String, Map<String, Map<String, String>>>
    return safeBrandText(products.getValue(product).getValue("native").getValue(key), "$product.$key")
}

@Suppress("UNCHECKED_CAST")
fun brandString(brand: Map<String, Any>, key: String): String {
    val strings = brand["strings"] as Map<String, String>
    return safeBrandText(strings.getValue(key), "strings.$key")
}

fun brandDefaultThemePair(brand: Map<String, Any>, profile: String): String {
    val raw = brand["defaultTheme"] as? String ?: "system"
    return when {
        raw == "system" -> if (profile == "krotri") "heather-pair" else "busnes-pair"
        Regex("""[a-z0-9\-]+""").matches(raw) -> raw
        else -> error("invalid defaultTheme in brand profile $profile: $raw")
    }
}

val kyBrand = loadBrand("brand-build.json")
val krotriBrand = loadBrand("brand-build-krotri.json")

fun com.android.build.api.dsl.ApplicationProductFlavor.applyBrand(profile: String, brand: Map<String, Any>) {
    val appName = brandProduct(brand, "kyauth")
    val launcherLabel = brandProduct(brand, "kyauth", "launcherLabel")
    val identityName = brandProduct(brand, "kyidentity")
    val mailName = brandProduct(brand, "kypost")
    val operatorLine = brandString(brand, "operatorLine")
    val defaultThemePair = brandDefaultThemePair(brand, profile)
    buildConfigField("String", "BRAND_PROFILE", "\"$profile\"")
    // Strings take the app as %1$s and the identity server as %2$s (Context.branded).
    buildConfigField("String", "BRAND_NAME", "\"$appName\"")
    buildConfigField("String", "IDENTITY_NAME", "\"$identityName\"")
    buildConfigField("String", "MAIL_NAME", "\"$mailName\"")
    buildConfigField("String", "OPERATOR_LINE", "\"$operatorLine\"")
    buildConfigField("String", "DEFAULT_THEME_PAIR", "\"$defaultThemePair\"")
    // Krotri builds pair only with Krotri Account and link its legal pages; Ky builds ask for a server.
    val krotri = profile == "krotri"
    buildConfigField("String", "IDENTITY_SERVER", if (krotri) "\"https://id.krotri.app\"" else "\"\"")
    buildConfigField("String", "REVIEW_PAIR_URL", if (krotri) "\"https://id.demo.krotri.app/review/pair\"" else "\"\"")
    buildConfigField("String", "REVIEW_ORIGIN", if (krotri) "\"https://id.demo.krotri.app\"" else "\"\"")
    buildConfigField("String", "EULA_URL", if (krotri) "\"https://krotri.com/eula.html\"" else "\"\"")
    buildConfigField("String", "PRIVACY_URL", if (krotri) "\"https://krotri.com/privacy.html\"" else "\"https://busnes.app/privacy.html\"")
    // Under the phone icon: launcherLabel (Auth on Play/Krotri, KyAuth on Ky). Accounts list shows identity_name.
    resValue("string", "app_name", launcherLabel)
    resValue("string", "identity_name", identityName)
}

android {
    namespace = "org.kysecurity.authenticator"
    compileSdk = 37

    defaultConfig {
        applicationId = "org.kysecurity.authenticator"
        minSdk = 31
        targetSdk = 36
        versionCode = 12
        versionName = "0.6.2.1"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        buildConfigField("boolean", "ALLOW_SCREENSHOTS", "false")
    }

    signingConfigs {
        signingMaterial?.let { material ->
            create("release") {
                storeFile = file(material.getValue("storeFile"))
                storePassword = material.getValue("storePassword")
                keyAlias = material.getValue("keyAlias")
                keyPassword = material.getValue("keyPassword")
            }
        }
    }

    buildFeatures {
        buildConfig = true
        resValues = true // app_name and identity_name, per flavor
    }

    // F-Droid rejects the Google-encrypted dependency block in an APK; Play reads it from the bundle.
    dependenciesInfo { includeInApk = false }

    // One applicationId for every variant: KyIdentity pins attestation to it, and the
    // org.kysecurity.identity account type can have only one owner on a device.
    // Brand is decoupled from channel; only play carries FCM dependencies.
    flavorDimensions += listOf("brand", "channel")
    productFlavors {
        create("krotri") {
            dimension = "brand"
            isDefault = true
            applyBrand("krotri", krotriBrand)
            manifestPlaceholders["kyBrand"] = "krotri"
        }
        create("ky") {
            dimension = "brand"
            applyBrand("ky", kyBrand)
            manifestPlaceholders["kyBrand"] = "ky"
        }
        create("play") {
            dimension = "channel"
            isDefault = true
            buildConfigField("boolean", "HAS_FCM", "true")
            manifestPlaceholders["kyChannel"] = "play"
        }
        // GitHub and F-Droid channels ship no Google code: UnifiedPush only, zxing for QR.
        create("github") {
            dimension = "channel"
            buildConfigField("boolean", "HAS_FCM", "false")
            manifestPlaceholders["kyChannel"] = "github"
        }
        create("fdroid") {
            dimension = "channel"
            buildConfigField("boolean", "HAS_FCM", "false")
            manifestPlaceholders["kyChannel"] = "fdroid"
        }
    }

    sourceSets {
        // Explicit fixture builds only: public loopback anchors never enter release sources.
        providers.gradleProperty("tlsFixtureDir").orNull?.let { fixturePath ->
            val fixture = file(fixturePath)
            getByName("debug").manifest.srcFile(fixture.resolve("AndroidManifest.xml"))
            getByName("debug").res.directories.add(fixture.resolve("res").path)
        }
        // Both: the Java source directories alone do not reach kotlinc for a flavor source set.
        // Only Play carries Firebase; GitHub and F-Droid share the Google-free source set.
        getByName("play").apply {
            java.directories.add("src/gms/java")
            kotlin.directories.add("src/gms/java")
            res.directories.add("src/gms/res")
            manifest.srcFile("src/gms/AndroidManifest.xml")
        }
        getByName("github").apply {
            java.directories.add("src/fdroid/java")
            kotlin.directories.add("src/fdroid/java")
        }
    }

    buildTypes {
        debug {
            // Debug builds run in an emulator/IDE capture surface. Release remains secure by default.
            buildConfigField("boolean", "ALLOW_SCREENSHOTS", "true")
            val debugCert = providers.gradleProperty("kyauthDebugConsumerCert").orNull.orEmpty()
            require(debugCert.isEmpty() || Regex("[0-9a-f]{64}").matches(debugCert)) {
                "kyauthDebugConsumerCert must be 64 lowercase hex characters (SHA-256 of the DER signing certificate)"
            }
            buildConfigField("String", "DEBUG_CONSUMER_CERT", "\"$debugCert\"")
        }
        release {
            buildConfigField("String", "DEBUG_CONSUMER_CERT", "\"\"")
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (signingMaterial != null) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

// Only Krotri Auth ships on Google Play.
androidComponents {
    beforeVariants { variant ->
        val brand = variant.productFlavors.firstOrNull { it.first == "brand" }?.second
        val channel = variant.productFlavors.firstOrNull { it.first == "channel" }?.second
        if (brand == "ky" && channel == "play") {
            variant.enable = false
        }
    }
    // -PauthStaging=true: a Krotri debug build that pairs with the UAT cell instead of production.
    onVariants { variant ->
        val brand = variant.productFlavors.firstOrNull { it.first == "brand" }?.second
        if (brand == "krotri" && variant.buildType == "debug" && providers.gradleProperty("authStaging").orNull == "true") {
            variant.buildConfigFields?.put(
                "IDENTITY_SERVER",
                com.android.build.api.variant.BuildConfigField("String", "\"https://id.staging.krotri.app\"", null),
            )
        }
    }
}

// Google dependencies belong to the Play channel only; all channels use ZXing.
val gmsImplementation = configurations.create("gmsImplementation")
configurations.named("playImplementation") { extendsFrom(gmsImplementation) }

dependencies {
    // AGP's lint tool resolves its own older Guava, Bouncy Castle, Commons Lang and HttpClient,
    // which have published advisories. Tooling only; they do not ship in the APK. Matches the
    // versions on the buildscript classpath.
    constraints {
        "androidLintTool"("com.google.guava:guava:33.8.0-jre")
        "androidLintTool"("org.bouncycastle:bcprov-jdk18on:1.87")
        "androidLintTool"("org.bouncycastle:bcpkix-jdk18on:1.87")
        "androidLintTool"("org.bouncycastle:bcutil-jdk18on:1.87")
        "androidLintTool"("org.apache.commons:commons-lang3:3.22.0")
        "androidLintTool"("org.apache.httpcomponents:httpclient:4.5.14")
    }
    implementation("androidx.core:core-ktx:1.20.0")
    implementation("androidx.appcompat:appcompat:1.8.0")
    implementation("com.google.android.material:material:1.14.0")
    implementation("androidx.biometric:biometric:1.4.0")
    gmsImplementation("com.google.firebase:firebase-messaging:26.0.3")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
    implementation("org.unifiedpush.android:connector:3.3.6")
    // WebPush HKDF. Already shipped by the connector (runtime scope); same version, so no new code in the APK.
    implementation("com.google.crypto.tink:tink:1.24.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20261213")
    // Fuzz tests (TotpUriParserFuzzTest). Jazzer's @FuzzTest is JUnit 5, so unit tests run on the
    // JUnit Platform and the JUnit 4 tests on the vintage engine. A plain run replays the seeds.
    testImplementation(platform("org.junit:junit-bom:6.1.3"))
    testImplementation("com.code-intelligence:jazzer-junit:0.30.0")
    testRuntimeOnly("org.junit.jupiter:junit-jupiter-engine")
    testRuntimeOnly("org.junit.vintage:junit-vintage-engine")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    androidTestImplementation("androidx.test:core:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
}
