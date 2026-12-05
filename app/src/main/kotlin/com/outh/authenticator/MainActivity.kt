package com.outh.authenticator

import android.os.Bundle
import android.content.Context
import android.content.ClipData
import android.content.ClipboardManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.*
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.*
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import coil3.compose.AsyncImage
import kotlinx.coroutines.delay
import org.json.JSONArray
import org.json.JSONObject
import java.nio.ByteBuffer
import java.nio.ByteOrder
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import java.util.Locale
import kotlin.math.ceil

data class Account(
    val name: String,
    val secret: String,
    val issuer: String
)

class MainActivity : ComponentActivity() {

    private lateinit var prefs: android.content.SharedPreferences

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val masterKey = MasterKey.Builder(this)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()

        prefs = EncryptedSharedPreferences.create(
            this,
            "outh_secure_storage",
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )

        setContent {
            OuthTheme {
                AuthenticatorScreen(
                    context = this,
                    prefs = prefs
                )
            }
        }
    }
}

@Composable
fun OuthTheme(content: @Composable () -> Unit) {

    val darkColors = darkColorScheme(
        primary = Color(0xFFB8A6FF),
        onPrimary = Color(0xFF21104F),
        background = Color(0xFF0D0D12),
        surface = Color(0xFF17171F),
        surfaceVariant = Color(0xFF242430),
        secondary = Color(0xFF9DDBFF)
    )

    MaterialTheme(
        colorScheme = darkColors,
        content = content
    )
}

fun recognizeCompany(name: String): String {

    val value = name.lowercase().trim()

    val companies = mapOf(
        "github" to "github.com",
        "supabase" to "supabase.com",
        "google" to "google.com",
        "microsoft" to "microsoft.com",
        "discord" to "discord.com",
        "amazon" to "amazon.com",
        "facebook" to "facebook.com",
        "cloudflare" to "cloudflare.com",
        "apple" to "apple.com",
        "gitlab" to "gitlab.com",
        "bitbucket" to "bitbucket.org",
        "vercel" to "vercel.com",
        "netlify" to "netlify.com",
        "roblox" to "roblox.com",
        "steam" to "steampowered.com"
    )

    return companies[value]
        ?: companies.entries.firstOrNull {
            value.contains(it.key)
        }?.value
        ?: value
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore("/")
            .takeIf { it.contains(".") && !it.contains(" ") }
        ?: ""
}

fun logoUrl(name: String): String {

    val domain = recognizeCompany(name)

    return if (domain.isNotEmpty()) {
        "https://www.google.com/s2/favicons?domain=$domain&sz=128"
    } else ""
}

fun base32Decode(input: String): ByteArray {

    val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    val clean = input
        .uppercase()
        .replace("=", "")
        .replace(" ", "")
        .replace("-", "")

    var buffer = 0
    var bitsLeft = 0

    val output = ArrayList<Byte>()

    for (char in clean) {

        val value = alphabet.indexOf(char)

        require(value >= 0) {
            "Invalid Base32 secret"
        }

        buffer = (buffer shl 5) or value
        bitsLeft += 5

        if (bitsLeft >= 8) {
            bitsLeft -= 8
            output.add(((buffer shr bitsLeft) and 255).toByte())
        }
    }

    return output.toByteArray()
}

fun generateTOTP(secret: String): String {

    val key = base32Decode(secret)

    val counter = System.currentTimeMillis() / 1000 / 30

    val data = ByteBuffer.allocate(8)
        .order(ByteOrder.BIG_ENDIAN)
        .putLong(counter)
        .array()

    val mac = Mac.getInstance("HmacSHA1")

    mac.init(
        SecretKeySpec(key, "HmacSHA1")
    )

    val hash = mac.doFinal(data)

    val offset = hash[hash.size - 1].toInt() and 0x0F

    val binary =
        ((hash[offset].toInt() and 0x7F) shl 24) or
        ((hash[offset + 1].toInt() and 0xFF) shl 16) or
        ((hash[offset + 2].toInt() and 0xFF) shl 8) or
        (hash[offset + 3].toInt() and 0xFF)

    return String.format(
        Locale.US,
        "%06d",
        binary % 1_000_000
    )
}

fun loadAccounts(prefs: android.content.SharedPreferences): List<Account> {

    return try {

        val json = JSONArray(
            prefs.getString("accounts", "[]")
        )

        (0 until json.length()).map { i ->

            val obj = json.getJSONObject(i)

            Account(
                obj.getString("name"),
                obj.getString("secret"),
                obj.getString("issuer")
            )
        }

    } catch (e: Exception) {
        emptyList()
    }
}

fun saveAccounts(
    prefs: android.content.SharedPreferences,
    accounts: List<Account>
) {

    val json = JSONArray()

    accounts.forEach {

        json.put(
            JSONObject().apply {
                put("name", it.name)
                put("secret", it.secret)
                put("issuer", it.issuer)
            }
        )
    }

    prefs.edit()
        .putString("accounts", json.toString())
        .apply()
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AuthenticatorScreen(
    context: Context,
    prefs: android.content.SharedPreferences
) {

    var accounts by remember {
        mutableStateOf(loadAccounts(prefs))
    }

    var showAdd by remember {
        mutableStateOf(false)
    }

    var currentTime by remember {
        mutableLongStateOf(System.currentTimeMillis())
    }

    var selectedAccount by remember {
        mutableStateOf<Account?>(null)
    }

    LaunchedEffect(Unit) {

        while (true) {
            currentTime = System.currentTimeMillis()
            delay(250)
        }
    }

    val remaining = 30 -
        ((currentTime / 1000) % 30).toInt()

    val progress = remaining / 30f

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,

        floatingActionButton = {

            ExtendedFloatingActionButton(
                onClick = { showAdd = true },
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary,
                icon = {
                    Icon(Icons.Default.Add, null)
                },
                text = {
                    Text("Add account")
                }
            )
        }

    ) { padding ->

        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 20.dp)
        ) {

            Spacer(Modifier.height(28.dp))

            Row(
                verticalAlignment = Alignment.CenterVertically
            ) {

                Box(
                    modifier = Modifier
                        .size(48.dp)
                        .clip(RoundedCornerShape(16.dp))
                        .background(
                            MaterialTheme.colorScheme.primary
                        ),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        Icons.Default.Shield,
                        null,
                        tint = MaterialTheme.colorScheme.onPrimary,
                        modifier = Modifier.size(28.dp)
                    )
                }

                Spacer(Modifier.width(14.dp))

                Column {

                    Text(
                        "OUTH",
                        fontSize = 23.sp,
                        fontWeight = FontWeight.Black,
                        letterSpacing = 2.sp
                    )

                    Text(
                        "AUTHENTICATOR",
                        fontSize = 10.sp,
                        letterSpacing = 2.sp,
                        color = Color.Gray
                    )
                }

                Spacer(Modifier.weight(1f))

                IconButton(
                    onClick = {
                        showAdd = true
                    }
                ) {
                    Icon(
                        Icons.Default.AddCircleOutline,
                        null,
                        tint = MaterialTheme.colorScheme.primary
                    )
                }
            }

            Spacer(Modifier.height(30.dp))

            Text(
                "Your accounts",
                fontSize = 27.sp,
                fontWeight = FontWeight.Bold
            )

            Text(
                "${accounts.size} protected accounts",
                color = Color.Gray,
                fontSize = 14.sp
            )

            Spacer(Modifier.height(20.dp))

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(18.dp))
                    .background(MaterialTheme.colorScheme.surface)
                    .padding(16.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {

                CircularProgressIndicator(
                    progress = { progress },
                    modifier = Modifier.size(38.dp),
                    strokeWidth = 4.dp,
                    color = MaterialTheme.colorScheme.primary,
                    trackColor = MaterialTheme.colorScheme.surfaceVariant
                )

                Spacer(Modifier.width(15.dp))

                Column {

                    Text(
                        "Token refresh",
                        fontWeight = FontWeight.SemiBold
                    )

                    Text(
                        "New codes in $remaining seconds",
                        color = Color.Gray,
                        fontSize = 12.sp
                    )
                }
            }

            Spacer(Modifier.height(20.dp))

            if (accounts.isEmpty()) {

                Box(
                    modifier = Modifier
                        .fillMaxSize(),
                    contentAlignment = Alignment.Center
                ) {

                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {

                        Icon(
                            Icons.Default.Security,
                            null,
                            modifier = Modifier.size(65.dp),
                            tint = Color.Gray
                        )

                        Spacer(Modifier.height(16.dp))

                        Text(
                            "No accounts yet",
                            fontWeight = FontWeight.Bold,
                            fontSize = 20.sp
                        )

                        Text(
                            "Add your first authenticator account.",
                            color = Color.Gray,
                            fontSize = 13.sp
                        )

                        Spacer(Modifier.height(20.dp))

                        Button(
                            onClick = { showAdd = true }
                        ) {
                            Text("Add account")
                        }
                    }
                }

            } else {

                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(13.dp),
                    contentPadding = PaddingValues(bottom = 100.dp)
                ) {

                    items(
                        accounts,
                        key = { it.name + it.issuer }
                    ) { account ->

                        AccountCard(
                            account = account,
                            currentTime = currentTime,
                            onClick = {
                                selectedAccount = account
                            },
                            onDelete = {

                                accounts = accounts - account
                                saveAccounts(prefs, accounts)
                            },
                            context = context
                        )
                    }
                }
            }
        }
    }

    if (showAdd) {

        AddAccountDialog(
            onDismiss = {
                showAdd = false
            },
            onAdd = { account ->

                accounts = accounts + account
                saveAccounts(prefs, accounts)
                showAdd = false
            }
        )
    }

    selectedAccount?.let { account ->

        AlertDialog(
            onDismissRequest = {
                selectedAccount = null
            },
            title = {
                Text("Remove account?")
            },
            text = {
                Text("Remove ${account.name} from OUTH Authenticator?")
            },
            confirmButton = {

                TextButton(
                    onClick = {

                        accounts = accounts - account
                        saveAccounts(prefs, accounts)
                        selectedAccount = null
                    }
                ) {
                    Text("Remove")
                }
            },
            dismissButton = {

                TextButton(
                    onClick = {
                        selectedAccount = null
                    }
                ) {
                    Text("Cancel")
                }
            }
        )
    }
}

@Composable
fun AccountCard(
    account: Account,
    currentTime: Long,
    onClick: () -> Unit,
    onDelete: () -> Unit,
    context: Context
) {

    val code = remember(account.secret, currentTime / 30000) {
        try {
            generateTOTP(account.secret)
        } catch (e: Exception) {
            "------"
        }
    }

    var expanded by remember {
        mutableStateOf(false)
    }

    val remaining = 30 -
        ((currentTime / 1000) % 30).toInt()

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable {
                expanded = !expanded
            },
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surface
        )
    ) {

        Column(
            modifier = Modifier.padding(18.dp)
        ) {

            Row(
                verticalAlignment = Alignment.CenterVertically
            ) {

                AsyncImage(
                    model = logoUrl(account.name),
                    contentDescription = account.name,
                    modifier = Modifier
                        .size(43.dp)
                        .clip(RoundedCornerShape(13.dp)),
                    onError = {}
                )

                Spacer(Modifier.width(13.dp))

                Column(
                    modifier = Modifier.weight(1f)
                ) {

                    Text(
                        account.name,
                        fontWeight = FontWeight.Bold,
                        fontSize = 16.sp
                    )

                    Text(
                        account.issuer.ifBlank { "Authenticator" },
                        color = Color.Gray,
                        fontSize = 12.sp
                    )
                }

                Box {

                    IconButton(
                        onClick = {
                            onDelete()
                        }
                    ) {
                        Icon(
                            Icons.Default.DeleteOutline,
                            null,
                            tint = Color.Gray
                        )
                    }
                }
            }

            Spacer(Modifier.height(22.dp))

            Text(
                text = if (code.length == 6)
                    "${code.take(3)} ${code.drop(3)}"
                else code,
                fontSize = 35.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 3.sp
            )

            Spacer(Modifier.height(12.dp))

            Row(
                verticalAlignment = Alignment.CenterVertically
            ) {

                LinearProgressIndicator(
                    progress = {
                        remaining / 30f
                    },
                    modifier = Modifier
                        .weight(1f)
                        .height(5.dp)
                        .clip(CircleShape),
                    color = MaterialTheme.colorScheme.primary,
                    trackColor = MaterialTheme.colorScheme.surfaceVariant
                )

                Spacer(Modifier.width(12.dp))

                Text(
                    "${remaining}s",
                    fontSize = 12.sp,
                    color = Color.Gray
                )

                Spacer(Modifier.width(12.dp))

                IconButton(
                    onClick = {

                        val clipboard =
                            context.getSystemService(
                                Context.CLIPBOARD_SERVICE
                            ) as ClipboardManager

                        clipboard.setPrimaryClip(
                            ClipData.newPlainText(
                                "Authenticator code",
                                code
                            )
                        )

                        Toast.makeText(
                            context,
                            "Code copied",
                            Toast.LENGTH_SHORT
                        ).show()
                    },
                    modifier = Modifier.size(36.dp)
                ) {

                    Icon(
                        Icons.Default.ContentCopy,
                        null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }

            if (expanded) {

                Spacer(Modifier.height(10.dp))

                Text(
                    "Tap the copy icon to copy your current code.",
                    color = Color.Gray,
                    fontSize = 12.sp
                )
            }
        }
    }
}

@Composable
fun AddAccountDialog(
    onDismiss: () -> Unit,
    onAdd: (Account) -> Unit
) {

    var name by remember {
        mutableStateOf("")
    }

    var issuer by remember {
        mutableStateOf("")
    }

    var secret by remember {
        mutableStateOf("")
    }

    var error by remember {
        mutableStateOf("")
    }

    AlertDialog(
        onDismissRequest = onDismiss,

        title = {
            Text(
                "Add authenticator",
                fontWeight = FontWeight.Bold
            )
        },

        text = {

            Column(
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {

                OutlinedTextField(
                    value = name,
                    onValueChange = {
                        name = it
                        if (issuer.isBlank()) issuer = it
                    },
                    label = {
                        Text("Service name")
                    },
                    placeholder = {
                        Text("GitHub")
                    },
                    singleLine = true
                )

                OutlinedTextField(
                    value = issuer,
                    onValueChange = {
                        issuer = it
                    },
                    label = {
                        Text("Account / issuer")
                    },
                    singleLine = true
                )

                OutlinedTextField(
                    value = secret,
                    onValueChange = {
                        secret = it.uppercase()
                            .filter { c ->
                                c.isLetterOrDigit() || c == '='
                            }
                        error = ""
                    },
                    label = {
                        Text("Secret key (Base32)")
                    },
                    placeholder = {
                        Text("JBSWY3DPEHPK3PXP")
                    },
                    singleLine = true
                )

                if (error.isNotEmpty()) {

                    Text(
                        error,
                        color = MaterialTheme.colorScheme.error,
                        fontSize = 12.sp
                    )
                }
            }
        },

        confirmButton = {

            Button(
                onClick = {

                    try {

                        require(name.isNotBlank()) {
                            "Enter a service name."
                        }

                        require(secret.isNotBlank()) {
                            "Enter a secret key."
                        }

                        generateTOTP(secret)

                        onAdd(
                            Account(
                                name.trim(),
                                secret.trim(),
                                issuer.trim()
                            )
                        )

                    } catch (e: Exception) {

                        error = e.message
                            ?: "Invalid secret key."
                    }
                }
            ) {
                Text("Add account")
            }
        },

        dismissButton = {

            TextButton(
                onClick = onDismiss
            ) {
                Text("Cancel")
            }
        }
    )
}
