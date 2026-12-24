package com.example.engine

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.lifecycleScope
import com.example.data.EngineDatabase
import com.example.data.PreferencesManager
import com.example.ui.theme.AegisGuardTheme
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

/**
 * Launched when the user taps "Delete App" or "Delete File" on a floating malware alert overlay.
 * Opens Android's official uninstall confirmation for apps, or offers Shizuku/Root removal when
 * Device Admin / system-app abuse is detected, or safely deletes/quarantines downloaded files.
 */
class ThreatActionActivity : ComponentActivity() {

    private var currentPackageName: String? = null

    private val uninstallLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) {
        val pkg = currentPackageName
        if (pkg != null) {
            val stillThere = ThreatRemediationManager(this).isPackageStillInstalled(pkg)
            if (!stillThere) {
                Toast.makeText(this, "Uninstalled successfully.", Toast.LENGTH_SHORT).show()
            } else {
                Toast.makeText(this, "App is still installed. If Device Admin blocked uninstall, use Shizuku/Root removal.", Toast.LENGTH_LONG).show()
            }
        }
        finish()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val itemName = intent.getStringExtra(EXTRA_ITEM_NAME) ?: "Detected item"
        val malwareType = intent.getStringExtra(EXTRA_MALWARE_TYPE) ?: "Malware"
        val signature = intent.getStringExtra(EXTRA_SIGNATURE) ?: "Unknown"
        val filePath = intent.getStringExtra(EXTRA_FILE_PATH).orEmpty()
        val pkgName = intent.getStringExtra(EXTRA_PACKAGE_NAME)
        val isPreview = intent.getBooleanExtra(EXTRA_IS_PREVIEW, false)
        currentPackageName = pkgName

        // For non-preview standard user apps without active Device Admin, go straight to Android's uninstall confirmation!
        if (!isPreview && !pkgName.isNullOrBlank()) {
            val hasAdmin = PrivilegedRemovalManager.getActiveAdminComponents(this, pkgName).isNotEmpty()
            val isSysApp = PrivilegedRemovalManager.isSystemApp(this, pkgName)
            if (!hasAdmin && !isSysApp) {
                val delIntent = Intent(Intent.ACTION_DELETE, Uri.parse("package:$pkgName"))
                runCatching {
                    uninstallLauncher.launch(delIntent)
                    return
                }
            }
        }

        setContent {
            AegisGuardTheme(darkTheme = true, dynamicColor = true) {
                val scope = rememberCoroutineScope()
                val remediation = remember { ThreatRemediationManager(this) }
                var statusMsg by remember { mutableStateOf<String?>(null) }
                val isApp = !pkgName.isNullOrBlank()
                val hasAdmin = remember(pkgName) {
                    if (isApp) PrivilegedRemovalManager.getActiveAdminComponents(this, pkgName!!).isNotEmpty() else false
                }
                val isSystem = remember(pkgName) {
                    if (isApp) PrivilegedRemovalManager.isSystemApp(this, pkgName!!) else false
                }
                val canRoot = remember { RuntimeAssetsManager.isRootAvailable() }
                val canShizuku = remember { PrivilegedRemovalManager.isShizukuGranted() }

                LaunchedEffect(Unit) {
                    if (isPreview) {
                        statusMsg = "This is a preview of the malware removal confirmation dialog. No app or file will be removed."
                    }
                }

                Surface(color = MaterialTheme.colorScheme.background.copy(alpha = 0.92f)) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(24.dp),
                        verticalArrangement = Arrangement.Center
                    ) {
                        Card(
                            shape = MaterialTheme.shapes.extraLarge,
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)
                        ) {
                            Column(modifier = Modifier.padding(22.dp)) {
                                Text(
                                    text = "Malware Removal Required",
                                    style = MaterialTheme.typography.headlineSmall,
                                    color = MaterialTheme.colorScheme.onErrorContainer
                                )
                                Spacer(modifier = Modifier.height(8.dp))
                                Text(
                                    text = "$itemName\nType: $malwareType\nSignature: $signature",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onErrorContainer
                                )
                                if (hasAdmin) {
                                    Spacer(modifier = Modifier.height(8.dp))
                                    Text(
                                        text = "Warning: This app holds Device Admin privileges.",
                                        style = MaterialTheme.typography.labelLarge,
                                        color = MaterialTheme.colorScheme.error
                                    )
                                }
                                if (isSystem) {
                                    Spacer(modifier = Modifier.height(6.dp))
                                    Text(
                                        text = "Warning: This app is installed as a system app.",
                                        style = MaterialTheme.typography.labelLarge,
                                        color = MaterialTheme.colorScheme.error
                                    )
                                }
                                if (!statusMsg.isNullOrBlank()) {
                                    Spacer(modifier = Modifier.height(10.dp))
                                    Text(
                                        text = statusMsg!!,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onErrorContainer
                                    )
                                }
                                Spacer(modifier = Modifier.height(18.dp))

                                if (!isPreview && isApp) {
                                    Button(
                                        onClick = {
                                            uninstallLauncher.launch(remediation.createOfficialUninstallIntent(pkgName!!))
                                        },
                                        modifier = Modifier.fillMaxWidth(),
                                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
                                    ) {
                                        Text("Uninstall (Android Prompt)")
                                    }
                                    if (canRoot || canShizuku) {
                                        Spacer(modifier = Modifier.height(8.dp))
                                        Button(
                                            onClick = {
                                                scope.launch {
                                                    val prefs = PreferencesManager(this@ThreatActionActivity).settingsFlow.first()
                                                    val res = PrivilegedRemovalManager.removeAppPrivileged(
                                                        context = this@ThreatActionActivity,
                                                        packageName = pkgName!!,
                                                        preferRoot = prefs.useRootIfAvailable,
                                                        preferShizuku = prefs.useShizukuIfAvailable
                                                    )
                                                    statusMsg = res.message
                                                    Toast.makeText(this@ThreatActionActivity, res.message, Toast.LENGTH_LONG).show()
                                                    if (res.success) finish()
                                                }
                                            },
                                            modifier = Modifier.fillMaxWidth()
                                        ) {
                                            Text(
                                                if (canRoot) "Force Remove (Root / Disable Admin)"
                                                else "Force Remove (Shizuku / Disable Admin)"
                                            )
                                        }
                                    }
                                } else if (!isPreview && filePath.isNotBlank()) {
                                    Button(
                                        onClick = {
                                            lifecycleScope.launch {
                                                val res = remediation.deleteFilePermanently(filePath)
                                                Toast.makeText(this@ThreatActionActivity, res.message, Toast.LENGTH_LONG).show()
                                                if (res.success) {
                                                    EngineDatabase.getInstance(this@ThreatActionActivity).dao().deleteActiveThreatByPath(filePath)
                                                }
                                                finish()
                                            }
                                        },
                                        modifier = Modifier.fillMaxWidth(),
                                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
                                    ) {
                                        Text("Delete Malicious File")
                                    }
                                }

                                Spacer(modifier = Modifier.height(10.dp))
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                                    OutlinedButton(onClick = { finish() }) {
                                        Text("Close")
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    companion object {
        const val EXTRA_ITEM_NAME = "extra_item_name"
        const val EXTRA_MALWARE_TYPE = "extra_malware_type"
        const val EXTRA_SIGNATURE = "extra_signature"
        const val EXTRA_FILE_PATH = "extra_file_path"
        const val EXTRA_PACKAGE_NAME = "extra_package_name"
        const val EXTRA_IS_PREVIEW = "extra_is_preview"
    }
}
