plugins {
    alias(libs.plugins.android.library)
}

android {
    namespace = "com.wifiguard.blacklist"
    compileSdk = 37

    defaultConfig {
        minSdk = 26
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(project(":core"))
    implementation(project(":database"))
    implementation(project(":gateway_integration"))
    implementation(libs.kotlinx.coroutines.android)
    testImplementation(libs.junit)
}
