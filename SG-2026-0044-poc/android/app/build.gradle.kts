plugins {
    id("com.android.application")
}

android {
    namespace = "poc.cve58837"
    compileSdk = 36

    defaultConfig {
        applicationId = "poc.cve58837"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
