plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "com.wifiguard.dashboard"
    compileSdk = 37

    defaultConfig {
        minSdk = 26
        consumerProguardFiles("consumer-rules.pro")
    }

    buildFeatures {
        compose = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(project(":core"))
    implementation(project(":database"))
    implementation(project(":device_discovery"))
    implementation(project(":firewall"))
    implementation(project(":domain_filter"))
    implementation(project(":traffic_monitor"))
    implementation(project(":gateway_integration"))
    implementation(project(":presentation"))
    implementation(libs.kotlinx.coroutines.android)
    testImplementation(libs.junit)
}
