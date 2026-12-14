pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "WifiGuard"

include(
    ":app",
    ":core",
    ":security",
    ":database",
    ":gateway_integration",
    ":provider_adapters",
    ":device_discovery",
    ":whitelist",
    ":blacklist",
    ":firewall",
    ":device_management",
    ":domain_filter",
    ":traffic_monitor",
    ":presentation",
    ":dashboard",
    ":settings"
)
