package com.example

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.example.engine.HoneypotManager
import com.example.engine.MalwareScannerEngine
import com.example.engine.RuntimeAssetsManager
import com.example.engine.ScanItem
import com.example.engine.SignatureDatabaseParser
import com.example.engine.ThreatCategory
import com.example.engine.ThreatClassifier
import com.example.engine.ThreatSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import com.example.engine.DatabaseUpdateManager
import com.example.engine.YaraXNativeBridge
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class AntivirusEngineTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun yaraRulesRequirement_requiresYarOrYaraInCustomRulesDirAndRejectsEmptyOrOtherFormats() {
        val customRulesDir = File(tempFolder.root, "customrules").apply { mkdirs() }

        // By default, YARA-X has no rules and is NOT ready until a .yar / .yara rules file is present.
        val emptyStatus = SignatureDatabaseParser.inspectLocalDatabase(customRulesDir)
        assertFalse(emptyStatus.isReady)
        assertEquals(0L, emptyStatus.totalSignatures)
        assertFalse(RuntimeAssetsManager.hasUsableDatabase(customRulesDir))

        // Invalid / non-YARA files must be rejected.
        val txtFile = File(tempFolder.root, "not_rules.txt").apply { writeText("hello world") }
        val jsonFile = File(tempFolder.root, "legacy.json").apply { writeText("""[{"id":1}]""") }
        val blankYar = File(tempFolder.root, "empty.yar").apply { writeText("// comments only") }
        assertFalse(SignatureDatabaseParser.isValidImportCandidate(txtFile))
        assertFalse(SignatureDatabaseParser.isValidImportCandidate(jsonFile))
        assertFalse(SignatureDatabaseParser.isValidImportCandidate(blankYar))

        // Valid .yar and .Yara formats must be accepted, and custom_rules.yar makes database ready.
        val upperYara = File(tempFolder.root, "sample.Yara").apply {
            writeText("rule UpperYaraTest { strings: \$a = \"malicious\" condition: \$a }")
        }
        assertTrue(SignatureDatabaseParser.isValidImportCandidate(upperYara))

        val customRules = File(customRulesDir, RuntimeAssetsManager.CUSTOM_RULES_FILE_NAME).apply {
            writeText(
                """
                rule Android_Test_A : trojan {
                    strings:
                        ${'$'}s = "bad_payload"
                    condition:
                        ${'$'}s
                }
                rule Android_Test_B {
                    condition:
                        false
                }
                """.trimIndent()
            )
        }
        val extraRules = File(customRulesDir, "extra_mobile.yara").apply {
            writeText(
                """
                rule Android_Extra_C {
                    strings:
                        ${'$'}x = "spy_module"
                    condition:
                        ${'$'}x
                }
                """.trimIndent()
            )
        }
        assertTrue(SignatureDatabaseParser.isValidImportCandidate(customRules))
        assertTrue(SignatureDatabaseParser.isValidImportCandidate(extraRules))
        val readyStatus = SignatureDatabaseParser.inspectLocalDatabase(customRulesDir)
        assertTrue(readyStatus.isReady)
        assertEquals(3L, readyStatus.totalSignatures)
        assertEquals(2, readyStatus.customRuleFiles)
        assertTrue(RuntimeAssetsManager.hasUsableDatabase(customRulesDir))
    }

    @Test
    fun runtimeAssets_freshInstallAutoInstallsBundledYaraForgeCoreRules() {
        val context: Context = ApplicationProvider.getApplicationContext()
        RuntimeAssetsManager.getYaraRulesDir(context).deleteRecursively()
        RuntimeAssetsManager.ensureInstalled(context)

        val rulesDir = RuntimeAssetsManager.getYaraRulesDir(context)
        val expectedFile = RuntimeAssetsManager.getCustomRulesFile(context)
        val expectedExtra = File(rulesDir, RuntimeAssetsManager.BUNDLED_EXTRA_RULES_FILE_NAME)
        val expectedMeta = RuntimeAssetsManager.getRulesMetaFile(context)
        val expectedCache = RuntimeAssetsManager.getCompiledYarcFile(context)
        val expectedTemp = RuntimeAssetsManager.getTempValidateFile(context)

        assertTrue(rulesDir.isDirectory)
        assertTrue(rulesDir.absolutePath.endsWith("/files/customrules"))
        assertTrue(expectedFile.absolutePath.endsWith("/files/customrules/custom_rules.yar"))
        assertTrue("Second bundled rules file must be auto-installed", expectedExtra.isFile && expectedExtra.length() > 500L)
        assertTrue(expectedMeta.isFile)
        assertTrue(expectedCache.absolutePath.endsWith("/files/customrules/compiled.yarc"))
        assertTrue(expectedTemp.absolutePath.endsWith("/temp_validate.yar"))
        assertTrue("Fresh install must auto-install bundled Core rules", expectedFile.exists() && expectedFile.length() > 1_000_000L)
        assertTrue("Bundled rules must make DB immediately ready", RuntimeAssetsManager.hasUsableDatabase(context))

        val extraText = expectedExtra.readText(Charsets.UTF_8)
        assertTrue(extraText.contains("rule EICAR_Virus_Test_Sample"))
        assertTrue(extraText.contains("X5O!P%@AP[4\\\\PZX54(P^)7CC)7}H+H*"))
        assertTrue(extraText.contains("X5O!P%@AP[4\\\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*"))
        assertTrue(extraText.contains("EICAR virus test (not a virus lol)"))

        val status = SignatureDatabaseParser.inspectLocalDatabase(rulesDir)
        assertTrue(status.isReady)
        assertEquals(2, status.customRuleFiles)
        assertEquals(5094L, status.totalSignatures)
        assertTrue(status.versionSummary.contains("YARA-Forge Core"))
    }

    @Test
    fun classify_usesActualSignatureEvidenceOnly() {
        val eicar = ThreatClassifier.classify("Eicar-Test-Signature", "/cache/eicar.txt", 68L)
        assertEquals(ThreatCategory.TEST_SAMPLE, eicar.category)
        assertEquals(ThreatSeverity.INFO, eicar.severity)

        val trojan = ThreatClassifier.classify("YaraX.Andr_Trojan_Agent", "/data/app/bad.apk", 1024L, "com.bad.app", "Bad App")
        assertEquals(ThreatCategory.TROJAN, trojan.category)
        assertEquals(ThreatSeverity.HIGH, trojan.severity)
        assertEquals("com.bad.app", trojan.packageName)
        assertEquals("Bad App", trojan.appLabel)

        val spyware = ThreatClassifier.classify("YaraX.Spyware_SpyNote", "/data/app/spy.apk", 2048L)
        assertEquals(ThreatCategory.SPYWARE, spyware.category)

        val ransom = ThreatClassifier.classify("YaraX.Ransomware_Locker", "/sdcard/lock.apk", 2048L)
        assertEquals(ThreatCategory.RANSOMWARE, ransom.category)
        assertEquals(ThreatSeverity.CRITICAL, ransom.severity)

        val adware = ThreatClassifier.classify("YaraX.Adware_HiddenAds", "/sdcard/ads.apk", 2048L)
        assertEquals(ThreatCategory.ADWARE, adware.category)
        assertEquals(ThreatSeverity.MEDIUM, adware.severity)

        val pua = ThreatClassifier.classify("PUA.Riskware_Tool", "/sdcard/tool.apk", 2048L)
        assertEquals(ThreatCategory.PUA, pua.category)
        assertEquals(ThreatSeverity.LOW, pua.severity)
    }

    @Test
    fun systemProtectedPathGuard_blocksCriticalDirectories() {
        assertTrue(ThreatClassifier.isSystemProtectedPath("/system/app/Settings.apk"))
        assertTrue(ThreatClassifier.isSystemProtectedPath("/vendor/bin/daemon"))
        assertTrue(ThreatClassifier.isSystemProtectedPath("/apex/com.android.runtime"))
        assertTrue(ThreatClassifier.isSystemProtectedPath("/product/priv-app/SystemUI"))
        assertTrue(ThreatClassifier.isSystemProtectedPath("/system_ext/priv-app/SystemUI/SystemUI.apk"))
        assertTrue(ThreatClassifier.isSystemProtectedPath("/odm/app/OemHelper/OemHelper.apk"))
        assertFalse(ThreatClassifier.isSystemProtectedPath("/storage/emulated/0/Download/sample.apk"))
        assertFalse(ThreatClassifier.isSystemProtectedPath("/data/app/~~abc/com.example.test/base.apk"))
    }

    @Test
    fun trustedSystemAppDecision_protectsUpdatedSystemAndPlatformSignedApps() {
        val flagSystem = android.content.pm.ApplicationInfo.FLAG_SYSTEM
        val flagUpdatedSystem = android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP

        assertTrue(
            ThreatClassifier.isTrustedSystemAppDecision(
                packageName = "com.android.chrome",
                filePath = "/data/app/~~xyz/com.android.chrome-1/base.apk",
                knownSystemFlag = false,
                installedAppFlags = flagSystem or flagUpdatedSystem,
                hasPlatformSignature = false
            )
        )
        assertTrue(
            ThreatClassifier.isTrustedSystemAppDecision(
                packageName = "com.samsung.android.example",
                filePath = "/data/app/~~xyz/com.samsung.android.example/base.apk",
                knownSystemFlag = false,
                installedAppFlags = 0,
                hasPlatformSignature = true
            )
        )
        assertFalse(
            ThreatClassifier.isTrustedSystemAppDecision(
                packageName = "com.untrusted.sideload",
                filePath = "/storage/emulated/0/Download/sketchy.apk",
                knownSystemFlag = false,
                installedAppFlags = 0,
                hasPlatformSignature = false
            )
        )
    }

    @Test
    fun prioritizeItems_scansHighRiskPackagesAndScriptsBeforePhotos() {
        val photo = ScanItem("/sdcard/Pictures/cat.jpg", 2_000_000L, 1L)
        val zip = ScanItem("/sdcard/Download/bundle.zip", 500_000L, 1L)
        val apk = ScanItem("/sdcard/Download/new_app.apk", 12_000_000L, 1L, isApp = true)
        val dlDoc = ScanItem("/sdcard/Download/readme.txt", 1_000L, 1L)

        val ordered = MalwareScannerEngine.prioritizeItems(listOf(photo, zip, apk, dlDoc))
        assertEquals(apk.path, ordered[0].path)
        assertEquals(zip.path, ordered[1].path)
        assertEquals(dlDoc.path, ordered[2].path)
        assertEquals(photo.path, ordered[3].path)
    }

    @Test
    fun honeypotCanaryFiles_haveValidMagicBytesAndNoEicar() {
        val dirs = HoneypotManager.DECOY_RELATIVE_DIRS
        assertEquals(4, dirs.size)
        assertTrue(dirs.contains("000_System_Backup_Vault"))
        assertTrue(dirs.contains("Documents/.sys_recovery_cache"))
        assertTrue(dirs.contains("Download/00_Important_Records"))
        assertTrue(dirs.contains("zzz_Archive_DoNotDelete"))

        val specs = HoneypotManager.CANARY_SPECS
        assertEquals(5, specs.size)
        for (spec in specs) {
            val bytes = HoneypotManager.buildCanaryBytes(spec)
            assertEquals(spec.targetSizeBytes, bytes.size)
            for (i in spec.magicHeader.indices) {
                assertEquals("Magic header mismatch for ${spec.fileName}", spec.magicHeader[i], bytes[i])
            }
            if (spec.trailerBytes.isNotEmpty()) {
                val start = bytes.size - spec.trailerBytes.size
                for (i in spec.trailerBytes.indices) {
                    assertEquals("Trailer mismatch for ${spec.fileName}", spec.trailerBytes[i], bytes[start + i])
                }
            }
            val text = String(bytes, Charsets.ISO_8859_1)
            assertFalse("Must never contain EICAR string", text.contains("EICAR-STANDARD"))
        }
    }

    @Test
    fun recursiveArchiveUnpacker_extractsNestedZipUntilAccessingActualYarFile() {
        val context: Context = ApplicationProvider.getApplicationContext()
        val updateMgr = DatabaseUpdateManager(context)

        // Create an inner zip containing "packages/core/rules_core.yar"
        val innerYarContent = """
            rule Test_Android_Core : mobile {
                strings:
                    ${'$'}sig = "sample_malware_pattern"
                condition:
                    ${'$'}sig
            }
        """.trimIndent()

        val innerZipBytes = ByteArrayOutputStream().use { baos ->
            ZipOutputStream(baos).use { zos ->
                zos.putNextEntry(ZipEntry("packages/core/rules_core.yar"))
                zos.write(innerYarContent.toByteArray(Charsets.UTF_8))
                zos.closeEntry()
            }
            baos.toByteArray()
        }

        // Create an outer zip containing the inner zip (nested archive)
        val outerZipBytes = ByteArrayOutputStream().use { baos ->
            ZipOutputStream(baos).use { zos ->
                zos.putNextEntry(ZipEntry("subfolder/inner_rules_archive.zip"))
                zos.write(innerZipBytes)
                zos.closeEntry()
                zos.putNextEntry(ZipEntry("readme.txt"))
                zos.write("documentation".toByteArray(Charsets.UTF_8))
                zos.closeEntry()
            }
            baos.toByteArray()
        }

        // Unpack recursively: must penetrate inner archive and extract actual rules_core.yar
        val extracted = updateMgr.extractAllYarEntriesRecursively(outerZipBytes)
        assertEquals(1, extracted.size)
        assertEquals("packages/core/rules_core.yar", extracted[0].first)
        val extractedContent = String(extracted[0].second, Charsets.UTF_8)
        assertTrue(extractedContent.contains("rule Test_Android_Core"))
        assertTrue(extractedContent.contains("sample_malware_pattern"))
    }

    @Test
    fun yaraSanitizer_bypassesDotnetAndUnknownModulesCleanly() {
        val context: Context = ApplicationProvider.getApplicationContext()
        val updateMgr = DatabaseUpdateManager(context)

        val rawRules = """
            import "dotnet"
            import "hash"
            import "pe"

            rule DotnetMalwareRule {
                meta:
                    description = "Requires dotnet module"
                condition:
                    dotnet.is_dotnet and dotnet.assembly.version.major == 4
            }

            rule StringMentionsDotnetLiteral {
                strings:
                    ${'$'}m = "dotnet.4.x64.dll" fullword wide
                condition:
                    ${'$'}m and pe.is_pe
            }

            rule PeStandardMalware {
                meta:
                    description = "Standard supported rule"
                strings:
                    ${'$'}a = "suspicious_payload"
                condition:
                    ${'$'}a and pe.is_pe
            }
        """.trimIndent()

        val sanitized = updateMgr.sanitizeYaraRuleSource(rawRules)

        // import "dotnet" must be commented out on its own line without eating import "hash"
        assertTrue(sanitized.contains("// [AegisGuard Bypassed Import] import \"dotnet\";\nimport \"hash\""))
        assertTrue(sanitized.contains("\nimport \"pe\""))

        // DotnetMalwareRule must be converted to condition: false
        assertTrue(sanitized.contains("rule DotnetMalwareRule {"))
        assertTrue(sanitized.contains("condition:\n        false"))
        assertFalse(sanitized.contains("dotnet.is_dotnet"))

        // Literal string mentioning "dotnet.4.x64.dll" must remain active
        assertTrue(sanitized.contains("rule StringMentionsDotnetLiteral {"))
        assertTrue(sanitized.contains("\$m and pe.is_pe"))

        // PeStandardMalware must remain fully intact
        assertTrue(sanitized.contains("rule PeStandardMalware {"))
        assertTrue(sanitized.contains("\$a and pe.is_pe"))
    }

    @Test
    fun zipExtension_isAllowedAndValidImportCandidate() {
        assertTrue(SignatureDatabaseParser.ALLOWED_RULE_EXTENSIONS.contains("zip"))
        val zipCandidate = File(tempFolder.root, "yara-forge-rules-core.zip").apply {
            writeBytes(byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x00, 0x00))
        }
        assertTrue(SignatureDatabaseParser.isValidImportCandidate(zipCandidate))
    }

    @Test
    fun combinedRulesSource_hoistsAndDeduplicatesImportsBeforeRules() {
        val file1 = File(tempFolder.root, "custom_rules.yar").apply {
            writeText(
                """
                import "hash"
                import "pe"
                rule FirstRule { condition: true }
                """.trimIndent()
            )
        }
        val file2 = File(tempFolder.root, "eicar_and_mobile.yar").apply {
            writeText(
                """
                import "pe"
                import "math"
                rule EICAR_Virus_Test_Sample { condition: false }
                """.trimIndent()
            )
        }

        val combined = YaraXNativeBridge.buildCombinedRulesSource(listOf(file1, file2))
        val firstRuleIdx = combined.indexOf("rule FirstRule")
        assertTrue(combined.indexOf("""import "hash"""") in 0 until firstRuleIdx)
        assertTrue(combined.indexOf("""import "pe"""") in 0 until firstRuleIdx)
        assertTrue(combined.indexOf("""import "math"""") in 0 until firstRuleIdx)
        assertEquals(1, Regex("""import "pe"""").findAll(combined).count())
        assertTrue(combined.contains("rule EICAR_Virus_Test_Sample"))
    }

    @Test
    fun selfAppExclusion_protectsAegisGuardApkAndInternalFilesWithoutBlockingHealthCheck() {
        val selfPkg = "com.aistudio.aegisguard.krtvqp"
        val sources = setOf("/data/app/~~abc/com.aistudio.aegisguard.krtvqp-1/base.apk")
        val internals = setOf("/data/user/0/$selfPkg/files", "/data/user/0/$selfPkg/cache")

        assertTrue(
            ThreatClassifier.isSelfAppOrFileDecision(
                selfPackageName = selfPkg,
                targetPackageName = selfPkg,
                filePath = "/storage/emulated/0/Download/AegisGuard-release.apk",
                selfSourceDirs = sources,
                selfInternalDirs = internals
            )
        )
        assertTrue(
            ThreatClassifier.isSelfAppOrFileDecision(
                selfPackageName = selfPkg,
                targetPackageName = null,
                filePath = "/data/app/~~abc/com.aistudio.aegisguard.krtvqp-1/base.apk",
                selfSourceDirs = sources,
                selfInternalDirs = internals
            )
        )
        assertTrue(
            ThreatClassifier.isSelfAppOrFileDecision(
                selfPackageName = selfPkg,
                targetPackageName = null,
                filePath = "/data/user/0/$selfPkg/files/customrules/eicar_and_mobile.yar",
                selfSourceDirs = sources,
                selfInternalDirs = internals
            )
        )
        assertTrue(
            ThreatClassifier.isSelfAppOrFileDecision(
                selfPackageName = selfPkg,
                targetPackageName = null,
                filePath = "/storage/emulated/0/Android/data/$selfPkg/files/test.yar",
                selfSourceDirs = sources,
                selfInternalDirs = internals
            )
        )
        // Health check sample and in-flight snapshots must still be scanned.
        assertFalse(
            ThreatClassifier.isSelfAppOrFileDecision(
                selfPackageName = selfPkg,
                targetPackageName = null,
                filePath = "/data/user/0/$selfPkg/cache/verification_sample/engine_health_check.txt",
                selfSourceDirs = sources,
                selfInternalDirs = internals
            )
        )
        assertFalse(
            ThreatClassifier.isSelfAppOrFileDecision(
                selfPackageName = selfPkg,
                targetPackageName = null,
                filePath = "/data/user/0/$selfPkg/cache/inflight_snap_12345.bin",
                selfSourceDirs = sources,
                selfInternalDirs = internals
            )
        )
        // External user files (e.g., eicar.txt in Downloads) must NOT be excluded.
        assertFalse(
            ThreatClassifier.isSelfAppOrFileDecision(
                selfPackageName = selfPkg,
                targetPackageName = null,
                filePath = "/storage/emulated/0/Download/eicar.txt",
                selfSourceDirs = sources,
                selfInternalDirs = internals
            )
        )
    }
}
