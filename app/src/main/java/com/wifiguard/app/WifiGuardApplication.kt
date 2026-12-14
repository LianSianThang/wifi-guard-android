package com.wifiguard.app

import android.app.Application

class WifiGuardApplication : Application() {
    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(this)
        container.startBackgroundMonitors()
    }
}
