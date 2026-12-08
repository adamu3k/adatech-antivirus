package online.adamun8n.adatech

import android.Manifest
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import online.adamun8n.adatech.ui.*

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { AdatechTheme { AppRoot() } }
        lifecycleScope.launch { ScanEngine.refreshSignatures() }
    }
}

private enum class Tab(val label: String) { Protection("Protection"), Apps("Apps"), License("License") }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AppRoot() {
    val activity = androidx.compose.ui.platform.LocalContext.current as ComponentActivity
    var tab by remember { mutableStateOf(Tab.Protection) }

    val permLauncher = androidx.activity.compose.rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) {}

    LaunchedEffect(Unit) {
        val perms = mutableListOf<String>()
        if (Build.VERSION.SDK_INT >= 33) {
            perms += Manifest.permission.READ_MEDIA_IMAGES
            perms += Manifest.permission.READ_MEDIA_VIDEO
            perms += Manifest.permission.READ_MEDIA_AUDIO
            perms += Manifest.permission.POST_NOTIFICATIONS
        } else {
            perms += Manifest.permission.READ_EXTERNAL_STORAGE
        }
        permLauncher.launch(perms.toTypedArray())
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.Security, null, Modifier.size(28.dp), tint = Brand)
                        Spacer(Modifier.width(8.dp))
                        Text("Adatech Antivirus", fontWeight = FontWeight.Bold)
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(titleContentColor = MaterialTheme.colorScheme.onSurface),
            )
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = tab == Tab.Protection,
                    onClick = { tab = Tab.Protection },
                    icon = { Icon(Icons.Filled.Security, null) },
                    label = { Text("Scan") },
                )
                NavigationBarItem(
                    selected = tab == Tab.Apps,
                    onClick = { tab = Tab.Apps },
                    icon = { Icon(Icons.Filled.Apps, null) },
                    label = { Text("Apps") },
                )
                NavigationBarItem(
                    selected = tab == Tab.License,
                    onClick = { tab = Tab.License },
                    icon = { Icon(Icons.Filled.VpnKey, null) },
                    label = { Text("License") },
                )
            }
        },
    ) { padding ->
        Box(Modifier.padding(padding).fillMaxSize()) {
            when (tab) {
                Tab.Protection -> ProtectionScreen(activity)
                Tab.Apps -> AppsScreen(activity)
                Tab.License -> LicenseScreen(activity)
            }
        }
    }
}

private fun verdictColor(v: ScanEngine.Verdict): Color = when (v) {
    ScanEngine.Verdict.MALICIOUS -> Danger
    ScanEngine.Verdict.SUSPICIOUS -> Warn
    ScanEngine.Verdict.CLEAN -> Good
}

@Composable
private fun ProtectionScreen(activity: ComponentActivity) {
    var scanning by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf("Ready to scan") }
    var results by remember { mutableStateOf<List<ScanEngine.FileResult>>(emptyList()) }
    var done by remember { mutableStateOf(false) }

    Column(Modifier.fillMaxSize().padding(20.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Box(
            Modifier.padding(top = 24.dp).size(150.dp).clip(CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            if (scanning) {
                CircularProgressIndicator(Modifier.size(150.dp), strokeWidth = 8.dp, color = Brand)
            } else {
                val ok = done && results.isEmpty()
                Icon(
                    Icons.Filled.Security,
                    null,
                    Modifier.size(96.dp),
                    tint = if (done) (if (ok) Good else Danger) else Brand,
                )
            }
        }
        Spacer(Modifier.height(20.dp))
        Text(
            if (done) (if (results.isEmpty()) "No threats found" else "${results.size} item(s) need attention")
            else "Protected",
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold,
        )
        Spacer(Modifier.height(6.dp))
        Text(status, style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center)
        Spacer(Modifier.height(20.dp))
        Button(
            enabled = !scanning,
            onClick = {
                scanning = true; done = false; results = emptyList()
                activity.lifecycleScope.launch {
                    val r = ScanEngine.quickScan(activity) { status = it }
                    results = r; scanning = false; done = true
                    status = if (r.isEmpty()) "Scan complete — everything looks clean." else "Scan complete."
                }
            },
        ) { Text(if (scanning) "Scanning…" else "Quick scan") }

        Spacer(Modifier.height(16.dp))
        LazyColumn(Modifier.fillMaxWidth()) {
            items(results) { r -> ResultCard(r.name, r.detail, r.verdict) }
        }
    }
}

@Composable
private fun AppsScreen(activity: ComponentActivity) {
    var loading by remember { mutableStateOf(false) }
    var apps by remember { mutableStateOf<List<ScanEngine.AppResult>>(emptyList()) }
    var done by remember { mutableStateOf(false) }

    Column(Modifier.fillMaxSize().padding(20.dp)) {
        Text("Installed app check", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(4.dp))
        Text(
            "Flags apps installed from outside a trusted store or requesting unusual permission combinations.",
            style = MaterialTheme.typography.bodyMedium,
        )
        Spacer(Modifier.height(12.dp))
        Button(
            enabled = !loading,
            onClick = {
                loading = true; done = false
                activity.lifecycleScope.launch {
                    apps = ScanEngine.scanInstalledApps(activity); loading = false; done = true
                }
            },
        ) { Text(if (loading) "Checking…" else "Check installed apps") }
        Spacer(Modifier.height(12.dp))
        if (done && apps.isEmpty()) Text("No risky apps found.", color = Good, fontWeight = FontWeight.Medium)
        LazyColumn(Modifier.fillMaxWidth()) {
            items(apps) { a -> ResultCard(a.label, "${a.packageName}\n${a.detail}", a.verdict) }
        }
    }
}

@Composable
private fun ResultCard(title: String, detail: String, verdict: ScanEngine.Verdict) {
    Card(Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
        Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Filled.Security, null, tint = verdictColor(verdict))
            Spacer(Modifier.width(12.dp))
            Column {
                Text(title, fontWeight = FontWeight.SemiBold)
                Text(detail, style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

@Composable
private fun LicenseScreen(activity: ComponentActivity) {
    var key by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }
    var plan by remember { mutableStateOf(LicenseClient.cachedPlan(activity)) }

    Column(Modifier.fillMaxSize().padding(20.dp).verticalScroll(rememberScrollState())) {
        Text("License", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(8.dp))
        if (plan != null && plan!!.isNotEmpty()) {
            Text("Active plan: $plan", color = Good, fontWeight = FontWeight.Medium)
            Spacer(Modifier.height(12.dp))
        }
        Text("Enter your Adatech license key to activate this device.", style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(12.dp))
        OutlinedTextField(
            value = key,
            onValueChange = { key = it.uppercase() },
            label = { Text("ADA-XXXX-XXXX-XXXX-XXXX") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(12.dp))
        Button(
            enabled = !busy && key.length >= 8,
            onClick = {
                busy = true; message = null
                activity.lifecycleScope.launch {
                    val r = LicenseClient.activate(activity, key)
                    busy = false
                    message = if (r.ok) "Activated! Plan: ${r.plan}" else "Failed: ${r.error}"
                    if (r.ok) plan = r.plan
                }
            },
        ) { Text(if (busy) "Activating…" else "Activate") }
        message?.let {
            Spacer(Modifier.height(12.dp))
            Text(it, color = if (it.startsWith("Activated")) Good else Danger)
        }
        Spacer(Modifier.height(24.dp))
        Text(
            "No key yet? Get one at antivirus.adamun8n.online",
            style = MaterialTheme.typography.bodySmall,
        )
    }
}
