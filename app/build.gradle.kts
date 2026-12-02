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

// Display names from ky-ui's generated brand-build.json. Refresh with
// `node <ky-ui>/scripts/brand.mjs [brand.json] > app/brand-build.json` (Node 26).
@Suppress("UNCHECKED_CAST")
val brandProducts = (groovy.json.JsonSlurper().parseText(
    providers.fileContents(layout.projectDirectory.file("brand-build.json")).asText.get(),
) as Map<String, Any>)["products"] as Map<String, Map<String, Map<String, String>>>
fun brandName(product: String, key: String = "name"): String = brandProducts.getValue(product).getValue("native").getValue(key).also {
    // Used verbatim in XML resources and Kotlin source, so refuse anything needing escaping.
    require(Regex("""[\p{L}\p{N} .\-]+""").matches(it)) { "brand-build.json $product.$key needs escaping: $it" }
}

android {
    namespace = "org.kysecurity.authenticator"
    compileSdk = 37

    defaultConfig {
        applicationId = "org.kysecurity.authenticator"
        minSdk = 31
        targetSdk = 36
        versionCode = 11
        versionName = "0.6.2"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        buildConfigField("boolean", "ALLOW_SCREENSHOTS", "false")
        // Strings take the app as %1$s and the identity server as %2$s (Context.branded).
        buildConfigField("String", "BRAND_NAME", "\"${brandName("kyauth")}\"")
        buildConfigField("String", "IDENTITY_NAME", "\"${brandName("kyidentity")}\"")
        // Under the phone icon: the short label (owner, 2026-12-01). The Accounts list shows the identity name.
        resValue("string", "app_name", brandName("kyauth", "launcherLabel"))
        resValue("string", "identity_name", brandName("kyidentity"))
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
        resValues = true // app_name and identity_name, above
    }

    // F-Droid rejects the Google-encrypted dependency block in an APK; Play reads it from the bundle.
    dependenciesInfo { includeInApk = false }

    // One applicationId for every channel: KyIdentity pins attestation to it, and the
    // org.kysecurity.identity account type can have only one owner on a device.
    flavorDimensions += "channel"
    productFlavors {
        create("play") {
            dimension = "channel"
            isDefault = true
            buildConfigField("boolean", "HAS_FCM", "true")
        }
        create("github") {
            dimension = "channel"
            buildConfigField("boolean", "HAS_FCM", "true")
        }
        // F-Droid ships no Google code: UnifiedPush only, zxing for QR.
        create("fdroid") {
            dimension = "channel"
            buildConfigField("boolean", "HAS_FCM", "false")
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
        listOf("play", "github").forEach { flavor ->
            getByName(flavor).java.directories.add("src/gms/java")
            getByName(flavor).kotlin.directories.add("src/gms/java")
            getByName(flavor).res.directories.add("src/gms/res")
            getByName(flavor).manifest.srcFile("src/gms/AndroidManifest.xml")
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

// Google dependencies, named once and extended into play and github only.
val gmsImplementation = configurations.create("gmsImplementation")
configurations.named("playImplementation") { extendsFrom(gmsImplementation) }
configurations.named("githubImplementation") { extendsFrom(gmsImplementation) }

dependencies {
    // AGP's lint tool resolves Guava 33.4.0, which has a published advisory. Tooling
    // only; it does not ship in the APK. Matches the buildscript constraint.
    constraints { "androidLintTool"("com.google.guava:guava:33.8.0-jre") }
    implementation("androidx.core:core-ktx:1.19.1")
    implementation("androidx.appcompat:appcompat:1.8.0")
    implementation("com.google.android.material:material:1.14.0")
    implementation("androidx.biometric:biometric:1.1.0")
    gmsImplementation("com.google.android.gms:play-services-code-scanner:16.1.0")
    gmsImplementation("com.google.firebase:firebase-messaging:26.0.2")
    "fdroidImplementation"("com.journeyapps:zxing-android-embedded:4.3.0")
    implementation("org.unifiedpush.android:connector:3.3.6")
    // WebPush HKDF. Already shipped by the connector (runtime scope); same version, so no new code in the APK.
    implementation("com.google.crypto.tink:tink:1.24.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20260814")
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
