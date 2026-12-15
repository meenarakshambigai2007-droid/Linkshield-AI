package com.linkshield.ai.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(entities = [ScanHistoryEntity::class], version = 1, exportSchema = false)
abstract class LinkShieldDatabase : RoomDatabase() {
    abstract fun scanHistoryDao(): ScanHistoryDao

    companion object {
        @Volatile
        private var instance: LinkShieldDatabase? = null

        fun getInstance(context: Context): LinkShieldDatabase {
            return instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    LinkShieldDatabase::class.java,
                    "linkshield_history.db"
                ).build().also { instance = it }
            }
        }
    }
}
