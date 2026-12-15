package com.linkshield.ai.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

/**
 * Stores only the sanitised URL, verdict, primary plain-language reason, and timestamp.
 * Raw incoming message text is NEVER persisted.
 */
@Entity(tableName = "scan_history")
data class ScanHistoryEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val sanitizedUrl: String,
    val verdict: String,
    val riskScore: Double,
    val primaryReason: String,
    val recommendedAction: String,
    val sourceApp: String,
    val scannedAtMillis: Long = System.currentTimeMillis()
)
