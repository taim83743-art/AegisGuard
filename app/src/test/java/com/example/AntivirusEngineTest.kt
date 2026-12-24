package com.example

import com.example.engine.SignatureDatabaseParser
import com.example.engine.ThreatCategory
import com.example.engine.ThreatClassifier
import com.example.engine.ThreatSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest

class AntivirusEngineTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun parseRealCvdHeader_extractsVersionAndSignatureCount() {
        val raw = "ClamAV-VDB:23 Dec 2026 06-28 +0000:28220:355843:90:8118ebe7bf476187c371b2d1186d9337:sig:builder:1798007280"
        val padded = raw.toByteArray(Charsets.US_ASCII).copyOf(SignatureDatabaseParser.HEADER_SIZE_BYTES)
        val header = SignatureDatabaseParser.parseHeaderBytes(padded)

        assertNotNull(header)
        assertEquals(28220, header!!.version)
        assertEquals(355843L, header.signatureCount)
        assertEquals(90, header.functionalityLevel)
        assertEquals("8118ebe7bf476187c371b2d1186d9337", header.md5Hex)
        assertEquals("23 Dec 2026 06-28 +0000", header.buildDate)
    }

    @Test
    fun parseHtmlChallengePage_returnsNull() {
        val html = "<!DOCTYPE html><html><head><title>Just a moment...</title></head></html>"
        assertNull(SignatureDatabaseParser.parseHeaderBytes(html.toByteArray(Charsets.US_ASCII)))
    }

    @Test
    fun verifyArchiveIntegrity_acceptsValidMd5AndRejectsCorruptPayload() {
        val payload = "sample-compressed-signature-payload-bytes".toByteArray(Charsets.UTF_8)
        val md5 = MessageDigest.getInstance("MD5").digest(payload).joinToString("") { "%02x".format(it) }
        val headerStr = "ClamAV-VDB:23 Dec 2026 06-28 +0000:100:42:90:$md5:dsig:test:1700000000"
        val headerBytes = ByteArray(SignatureDatabaseParser.HEADER_SIZE_BYTES) { ' '.code.toByte() }
        val src = headerStr.toByteArray(Charsets.US_ASCII)
        System.arraycopy(src, 0, headerBytes, 0, src.size)

        val validFile = File(tempFolder.root, "daily.cvd")
        validFile.writeBytes(ByteArrayOutputStream().apply {
            write(headerBytes)
            write(payload)
        }.toByteArray())

        val okResult = SignatureDatabaseParser.verifyArchiveIntegrity(validFile)
        assertTrue(okResult.isSuccess)
        assertEquals(100, okResult.getOrNull()?.version)
        assertEquals(42L, okResult.getOrNull()?.signatureCount)

        val corruptFile = File(tempFolder.root, "corrupt.cvd")
        corruptFile.writeBytes(ByteArrayOutputStream().apply {
            write(headerBytes)
            write("tampered-payload-bytes".toByteArray(Charsets.UTF_8))
        }.toByteArray())

        val failResult = SignatureDatabaseParser.verifyArchiveIntegrity(corruptFile)
        assertTrue(failResult.isFailure)
    }

    @Test
    fun parseEngineLine_parsesInfectedCleanErrorAndExcluded() {
        val infected = ThreatClassifier.parseEngineLine("/storage/emulated/0/Download/eicar.com: Eicar-Test-Signature FOUND")
        assertTrue(infected is ThreatClassifier.ParsedLine.Infected)
        infected as ThreatClassifier.ParsedLine.Infected
        assertEquals("/storage/emulated/0/Download/eicar.com", infected.path)
        assertEquals("Eicar-Test-Signature", infected.signature)

        val clean = ThreatClassifier.parseEngineLine("/storage/emulated/0/Download/notes.pdf: OK")
        assertTrue(clean is ThreatClassifier.ParsedLine.Clean)

        val error = ThreatClassifier.parseEngineLine("/storage/emulated/0/Android/data/foo: Permission denied ERROR")
        assertTrue(error is ThreatClassifier.ParsedLine.Error)
    }

    @Test
    fun classify_usesActualSignatureEvidenceOnly() {
        val eicar = ThreatClassifier.classify("Eicar-Test-Signature", "/cache/eicar.txt", 68L)
        assertEquals(ThreatCategory.TEST_SAMPLE, eicar.category)
        assertEquals(ThreatSeverity.INFO, eicar.severity)

        val trojan = ThreatClassifier.classify("Andr.Trojan.Agent-1012", "/data/app/bad.apk", 1024L, "com.bad.app", "Bad App")
        assertEquals(ThreatCategory.TROJAN, trojan.category)
        assertEquals(ThreatSeverity.HIGH, trojan.severity)
        assertEquals("com.bad.app", trojan.packageName)

        val spyware = ThreatClassifier.classify("Andr.Spyware.SpyNote-4", "/data/app/spy.apk", 2048L)
        assertEquals(ThreatCategory.SPYWARE, spyware.category)

        val ransom = ThreatClassifier.classify("Andr.Ransomware.Locker-7", "/sdcard/lock.apk", 2048L)
        assertEquals(ThreatCategory.RANSOMWARE, ransom.category)
        assertEquals(ThreatSeverity.CRITICAL, ransom.severity)

        val adware = ThreatClassifier.classify("Andr.Adware.HiddenAds-3", "/sdcard/ads.apk", 2048L)
        assertEquals(ThreatCategory.ADWARE, adware.category)
        assertEquals(ThreatSeverity.MEDIUM, adware.severity)

        val pua = ThreatClassifier.classify("PUA.Andr.Riskware.Tool-1", "/sdcard/tool.apk", 2048L)
        assertEquals(ThreatCategory.PUA, pua.category)
        assertEquals(ThreatSeverity.LOW, pua.severity)
    }

    @Test
    fun systemProtectedPathGuard_blocksCriticalDirectories() {
        assertTrue(ThreatClassifier.isSystemProtectedPath("/system/app/Settings.apk"))
        assertTrue(ThreatClassifier.isSystemProtectedPath("/vendor/bin/daemon"))
        assertTrue(ThreatClassifier.isSystemProtectedPath("/apex/com.android.runtime"))
        assertTrue(ThreatClassifier.isSystemProtectedPath("/product/priv-app/SystemUI"))
        assertFalse(ThreatClassifier.isSystemProtectedPath("/storage/emulated/0/Download/sample.apk"))
        assertFalse(ThreatClassifier.isSystemProtectedPath("/data/app/~~abc/com.example.test/base.apk"))
    }

    @Test
    fun apkInspector_ignoresBenignAndFlagsHighRiskDropperOrOverlayTrojan() {
        val benign = com.example.engine.AndroidApkInspector.ApkRiskSignals(
            permissions = setOf("android.permission.INTERNET"),
            hasAccessibilityService = false,
            hasNotificationListener = false,
            hasDeviceAdmin = false,
            embeddedPayloads = emptyList(),
            nativeLibCount = 1,
            dexCount = 1,
            packageName = "com.example.notes",
            appLabel = "Notes",
            isSystemApp = false
        )
        assertNull(com.example.engine.AndroidApkInspector.evaluateSignals(benign))

        val trojan = com.example.engine.AndroidApkInspector.ApkRiskSignals(
            permissions = setOf(
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.REQUEST_INSTALL_PACKAGES",
                "android.permission.INTERNET"
            ),
            hasAccessibilityService = true,
            hasNotificationListener = false,
            hasDeviceAdmin = false,
            embeddedPayloads = emptyList(),
            nativeLibCount = 0,
            dexCount = 1,
            packageName = "com.bad.helper",
            appLabel = "Update Service",
            isSystemApp = false
        )
        val finding = com.example.engine.AndroidApkInspector.evaluateSignals(trojan)
        assertNotNull(finding)
        assertEquals(ThreatCategory.TROJAN, finding!!.category)
        assertTrue(finding.reason.contains("Accessibility"))

        val dropperSystem = trojan.copy(
            embeddedPayloads = listOf("assets/payload.apk"),
            isSystemApp = true
        )
        assertNull(com.example.engine.AndroidApkInspector.evaluateSignals(dropperSystem))
    }

    @Test
    fun prioritizeItems_scansHighRiskPackagesAndScriptsBeforePhotos() {
        val photo = com.example.engine.ScanItem("/sdcard/Pictures/cat.jpg", 2_000_000L, 1L)
        val zip = com.example.engine.ScanItem("/sdcard/Download/bundle.zip", 500_000L, 1L)
        val apk = com.example.engine.ScanItem("/sdcard/Download/new_app.apk", 12_000_000L, 1L, isApp = true)
        val dlDoc = com.example.engine.ScanItem("/sdcard/Download/readme.txt", 1_000L, 1L)

        val ordered = com.example.engine.MalwareScannerEngine.prioritizeItems(listOf(photo, zip, apk, dlDoc))
        assertEquals(apk.path, ordered[0].path)
        assertEquals(zip.path, ordered[1].path)
        assertEquals(dlDoc.path, ordered[2].path)
        assertEquals(photo.path, ordered[3].path)
    }
}
