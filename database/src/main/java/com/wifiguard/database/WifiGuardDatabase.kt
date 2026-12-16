package com.wifiguard.database

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import com.wifiguard.database.dao.BlockedDomainDao
import com.wifiguard.database.dao.DeviceDao
import com.wifiguard.database.dao.DomainFilterLogDao
import com.wifiguard.database.dao.FirewallRuleDao
import com.wifiguard.database.dao.GatewayProfileDao
import com.wifiguard.database.dao.SecurityEventDao
import com.wifiguard.database.dao.SettingDao
import com.wifiguard.database.dao.TrafficSampleDao
import com.wifiguard.database.entity.BlockedDomainEntity
import com.wifiguard.database.entity.DeviceEntity
import com.wifiguard.database.entity.DomainFilterLogEntity
import com.wifiguard.database.entity.FirewallRuleEntity
import com.wifiguard.database.entity.GatewayProfileEntity
import com.wifiguard.database.entity.SecurityEventEntity
import com.wifiguard.database.entity.SettingEntity
import com.wifiguard.database.entity.TrafficSampleEntity

@Database(
    entities = [
        DeviceEntity::class,
        FirewallRuleEntity::class,
        BlockedDomainEntity::class,
        DomainFilterLogEntity::class,
        TrafficSampleEntity::class,
        SecurityEventEntity::class,
        GatewayProfileEntity::class,
        SettingEntity::class
    ],
    version = 3,
    exportSchema = true
)
abstract class WifiGuardDatabase : RoomDatabase() {
    abstract fun deviceDao(): DeviceDao
    abstract fun firewallRuleDao(): FirewallRuleDao
    abstract fun blockedDomainDao(): BlockedDomainDao
    abstract fun domainFilterLogDao(): DomainFilterLogDao
    abstract fun trafficSampleDao(): TrafficSampleDao
    abstract fun securityEventDao(): SecurityEventDao
    abstract fun gatewayProfileDao(): GatewayProfileDao
    abstract fun settingDao(): SettingDao

    companion object {
        fun build(context: Context): WifiGuardDatabase = Room.databaseBuilder(
            context.applicationContext,
            WifiGuardDatabase::class.java,
            "wifiguard.db"
        ).fallbackToDestructiveMigration(dropAllTables = true).build()
    }
}

object SettingKeys {
    const val AUTO_CLASSIFY_PENDING = "auto_classify_pending"
    const val DEFAULT_DENY_ENABLED = "default_deny_enabled"
    const val SCAN_INTERVAL_SECONDS = "scan_interval_seconds"
    const val UPSTREAM_DNS = "upstream_dns"
    const val LOCAL_VPN_ENABLED = "local_vpn_enabled"
}
