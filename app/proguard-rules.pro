# Application ProGuard / R8 rules for WiFi Guard

# Kotlinx Serialization
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.SerializationKt
-keep,includedescriptorclasses class com.wifiguard.**$$serializer { *; }
-keepclassmembers class com.wifiguard.** {
    *** Companion;
}
-keepclasseswithmembers class com.wifiguard.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# Room Database
-keep class * extends androidx.room.RoomDatabase
-dontwarn androidx.room.paging.**

# OkHttp / Retrofit
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn retrofit2.**
