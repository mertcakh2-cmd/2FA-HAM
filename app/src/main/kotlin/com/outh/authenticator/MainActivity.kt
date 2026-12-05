package com.outh.authenticator

import android.content.Context
import android.content.ClipData
import android.content.ClipboardManager
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.animation.*
import androidx.compose.animation.core.*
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
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.*
import androidx.compose.ui.draw.*
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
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
import java.util.Locale
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

// --------------------------------------------------
// DATA
// --------------------------------------------------

data class Account(
val name: String,
val secret: String,
val issuer: String
)

// --------------------------------------------------
// ACTIVITY
// --------------------------------------------------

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
            OuthApp(
                context = this,
                prefs = prefs
            )
        }
    }
}

}

// --------------------------------------------------
// THEME
// --------------------------------------------------

private val OuthBackground = Color(0xFF090A10)
private val OuthSurface = Color(0xFF141621)
private val OuthSurface2 = Color(0xFF1D2030)
private val OuthPrimary = Color(0xFFB9A5FF)
private val OuthSecondary = Color(0xFF8BD5FF)

@Composable
fun OuthTheme(content: @Composable () -> Unit) {

val colors = darkColorScheme(
    primary = OuthPrimary,
    onPrimary = Color(0xFF211047),
    secondary = OuthSecondary,
    background = OuthBackground,
    surface = OuthSurface,
    surfaceVariant = OuthSurface2,
    onSurface = Color(0xFFF3F0FF),
    onSurfaceVariant = Color(0xFFB5B2C5),
    error = Color(0xFFFF7185)
)

MaterialTheme(
    colorScheme = colors,
    typography = Typography(
        headlineLarge = Typography().headlineLarge.copy(
            fontWeight = FontWeight.Bold
        ),
        titleLarge = Typography().titleLarge.copy(
            fontWeight = FontWeight.Bold
        ),
        bodyLarge = Typography().bodyLarge.copy(
            lineHeight = 25.sp
        )
    ),
    content = content
)

}

// --------------------------------------------------
// COMPANY RECOGNITION
// --------------------------------------------------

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
    ?: ""

}

fun logoUrl(name: String): String {

val domain = recognizeCompany(name)

return if (domain.isNotEmpty()) {
    "https://www.google.com/s2/favicons?domain=$domain&sz=128"
} else ""

}

// --------------------------------------------------
// TOTP ENGINE
// --------------------------------------------------

fun base32Decode(input: String): ByteArray {

val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

val clean = input.uppercase()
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

require(output.isNotEmpty()) {
    "Empty secret"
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

// --------------------------------------------------
// STORAGE
// --------------------------------------------------

fun loadAccounts(
prefs: android.content.SharedPreferences
): List<Account> {

return try {

    val json = JSONArray(
        prefs.getString("accounts", "[]")
    )

    (0 until json.length()).map {

        val obj = json.getJSONObject(it)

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

// --------------------------------------------------
// MAIN APP
// --------------------------------------------------

@Composable
fun OuthApp(
context: Context,
prefs: android.content.SharedPreferences
) {

var onboarding by rememberSaveable {
    mutableStateOf(
        !prefs.getBoolean("onboarding_complete", false)
    )
}

var accounts by remember {
    mutableStateOf(loadAccounts(prefs))
}

var showAdd by remember {
    mutableStateOf(false)
}

var currentTime by remember {
    mutableLongStateOf(System.currentTimeMillis())
}

var copiedAccount by remember {
    mutableStateOf("")
}

LaunchedEffect(Unit) {
    while (true) {
        currentTime = System.currentTimeMillis()
        delay(250)
    }
}

AnimatedContent(
    targetState = onboarding,
    transitionSpec = {
        fadeIn(tween(400)) togetherWith
            fadeOut(tween(250))
    },
    label = "onboarding"
) { showTutorial ->

    if (showTutorial) {

        WelcomeScreen(
            onStart = {
                prefs.edit()
                    .putBoolean("onboarding_complete", true)
                    .apply()

                onboarding = false
            }
        )

    } else {

        MainDashboard(
            accounts = accounts,
            currentTime = currentTime,
            copiedAccount = copiedAccount,
            onAdd = {
                showAdd = true
            },
            onCopy = { code, name ->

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

                copiedAccount = name

                Toast.makeText(
                    context,
                    "Code copied",
                    Toast.LENGTH_SHORT
                ).show()
            },
            onDelete = { account ->

                accounts = accounts - account
                saveAccounts(prefs, accounts)
            }
        )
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

}

// --------------------------------------------------
// WELCOME TUTORIAL
// --------------------------------------------------

@Composable
fun WelcomeScreen(
onStart: () -> Unit
) {

var page by rememberSaveable {
    mutableIntStateOf(0)
}

val titles = listOf(
    "Your security,\nunder your control.",
    "One code.\nEvery 30 seconds.",
    "Everything.\nIn one place."
)

val descriptions = listOf(
    "Welcome to OUTH Authenticator. Keep your two-factor authentication codes organized in one secure place.",
    "Your authentication codes automatically refresh every 30 seconds using the TOTP standard.",
    "Add services like GitHub, Supabase, Google and more. QR importing is coming in a future update."
)

val icons = listOf(
    Icons.Default.Shield,
    Icons.Default.Autorenew,
    Icons.Default.Security
)

Column(
    modifier = Modifier
        .fillMaxSize()
        .background(OuthBackground)
        .padding(26.dp),
    horizontalAlignment = Alignment.CenterHorizontally
) {

    Spacer(Modifier.height(35.dp))

    Image(
        painter = painterResource(R.drawable.ic_launcher),
        contentDescription = "OUTH Authenticator",
        modifier = Modifier
            .size(90.dp)
            .clip(RoundedCornerShape(27.dp))
    )

    Spacer(Modifier.height(18.dp))

    Text(
        "OUTH AUTHENTICATOR",
        fontSize = 13.sp,
        letterSpacing = 3.sp,
        fontWeight = FontWeight.Bold,
        color = OuthPrimary
    )

    Spacer(Modifier.weight(1f))

    AnimatedContent(
        targetState = page,
        transitionSpec = {
            fadeIn(tween(350)) +
                scaleIn(initialScale = 0.9f, animationSpec = tween(350)) togetherWith
                fadeOut(tween(200))
        },
        label = "tutorial"
    ) { current ->

        Column(
            horizontalAlignment = Alignment.CenterHorizontally
        ) {

            Box(
                modifier = Modifier
                    .size(190.dp)
                    .clip(RoundedCornerShape(55.dp))
                    .background(
                        OuthPrimary.copy(alpha = 0.10f)
                    ),
                contentAlignment = Alignment.Center
            ) {

                Box(
                    modifier = Modifier
                        .size(140.dp)
                        .clip(CircleShape)
                        .background(
                            OuthPrimary.copy(alpha = 0.12f)
                        ),
                    contentAlignment = Alignment.Center
                ) {

                    Icon(
                        icons[current],
                        null,
                        tint = OuthPrimary,
                        modifier = Modifier.size(75.dp)
                    )
                }
            }

            Spacer(Modifier.height(38.dp))

            Text(
                titles[current],
                fontSize = 34.sp,
                lineHeight = 42.sp,
                fontWeight = FontWeight.ExtraBold,
                textAlign = TextAlign.Center
            )

            Spacer(Modifier.height(18.dp))

            Text(
                descriptions[current],
                color = Color.Gray,
                fontSize = 15.sp,
                lineHeight = 24.sp,
                textAlign = TextAlign.Center,
                modifier = Modifier.padding(horizontal = 10.dp)
            )
        }
    }

    Spacer(Modifier.weight(1f))

    Row(
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {

        repeat(3) { index ->

            val width by animateDpAsState(
                if (index == page) 32.dp else 9.dp,
                label = "indicator"
            )

            Box(
                modifier = Modifier
                    .width(width)
                    .height(8.dp)
                    .clip(CircleShape)
                    .background(
                        if (index == page) OuthPrimary
                        else OuthSurface2
                    )
            )
        }
    }

    Spacer(Modifier.height(30.dp))

    Button(
        onClick = {
            if (page < 2) page++ else onStart()
        },
        modifier = Modifier
            .fillMaxWidth()
            .height(58.dp),
        shape = RoundedCornerShape(19.dp)
    ) {

        Text(
            if (page == 2) "Get started" else "Continue",
            fontWeight = FontWeight.Bold,
            fontSize = 16.sp
        )

        Spacer(Modifier.width(8.dp))

        Icon(Icons.Default.ArrowForward, null)
    }

    TextButton(
        onClick = onStart
    ) {
        Text(
            "Skip tutorial",
            color = Color.Gray
        )
    }
}

}

// --------------------------------------------------
// DASHBOARD
// --------------------------------------------------

@Composable
fun MainDashboard(
accounts: List<Account>,
currentTime: Long,
copiedAccount: String,
onAdd: () -> Unit,
onCopy: (String, String) -> Unit,
onDelete: (Account) -> Unit
) {

var menuExpanded by remember {
    mutableStateOf(false)
}

var showAbout by remember {
    mutableStateOf(false)
}

val remaining = 30 -
    ((currentTime / 1000) % 30).toInt()

val progress = remaining / 30f

Scaffold(
    containerColor = OuthBackground,

    floatingActionButton = {

        ExtendedFloatingActionButton(
            onClick = onAdd,
            containerColor = OuthPrimary,
            contentColor = Color(0xFF24134B),
            shape = RoundedCornerShape(19.dp),
            icon = {
                Icon(Icons.Default.Add, null)
            },
            text = {
                Text(
                    "Add account",
                    fontWeight = FontWeight.Bold
                )
            }
        )
    }

) { padding ->

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(padding),
        contentPadding = PaddingValues(
            start = 20.dp,
            end = 20.dp,
            top = 22.dp,
            bottom = 110.dp
        ),
        verticalArrangement = Arrangement.spacedBy(17.dp)
    ) {

        item {

            Row(
                verticalAlignment = Alignment.CenterVertically
            ) {

                Image(
                    painter = painterResource(R.drawable.ic_launcher),
                    contentDescription = "OUTH",
                    modifier = Modifier
                        .size(49.dp)
                        .clip(RoundedCornerShape(16.dp))
                )

                Spacer(Modifier.width(13.dp))

                Column {

                    Text(
                        "OUTH",
                        fontSize = 23.sp,
                        fontWeight = FontWeight.ExtraBold,
                        letterSpacing = 2.sp
                    )

                    Text(
                        "AUTHENTICATOR",
                        fontSize = 9.sp,
                        color = OuthPrimary,
                        letterSpacing = 2.sp
                    )
                }

                Spacer(Modifier.weight(1f))

                IconButton(
                    onClick = {
                        showAbout = true
                    }
                ) {
                    Icon(
                        Icons.Default.Info,
                        null,
                        tint = Color.Gray
                    )
                }
            }
        }

        item {

            Column {

                Text(
                    "Your security.",
                    fontSize = 30.sp,
                    fontWeight = FontWeight.ExtraBold
                )

                Text(
                    "Your accounts, protected.",
                    fontSize = 15.sp,
                    color = Color.Gray
                )
            }
        }

        item {

            Card(
                shape = RoundedCornerShape(25.dp),
                colors = CardDefaults.cardColors(
                    containerColor = OuthSurface
                ),
                modifier = Modifier.fillMaxWidth()
            ) {

                Column(
                    modifier = Modifier.padding(20.dp)
                ) {

                    Row(
                        verticalAlignment = Alignment.CenterVertically
                    ) {

                        Box(
                            modifier = Modifier
                                .size(42.dp)
                                .clip(RoundedCornerShape(14.dp))
                                .background(
                                    OuthPrimary.copy(alpha = 0.13f)
                                ),
                            contentAlignment = Alignment.Center
                        ) {

                            Icon(
                                Icons.Default.Autorenew,
                                null,
                                tint = OuthPrimary
                            )
                        }

                        Spacer(Modifier.width(13.dp))

                        Column(
                            modifier = Modifier.weight(1f)
                        ) {

                            Text(
                                "Token synchronization",
                                fontWeight = FontWeight.Bold
                            )

                            Text(
                                "Next refresh in $remaining seconds",
                                fontSize = 12.sp,
                                color = Color.Gray
                            )
                        }

                        CircularProgressIndicator(
                            progress = { progress },
                            modifier = Modifier.size(39.dp),
                            strokeWidth = 4.dp,
                            color = OuthPrimary,
                            trackColor = OuthSurface2
                        )
                    }

                    Spacer(Modifier.height(17.dp))

                    LinearProgressIndicator(
                        progress = { progress },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(5.dp)
                            .clip(CircleShape),
                        color = OuthPrimary,
                        trackColor = OuthSurface2
                    )
                }
            }
        }

        item {

            Row(
                verticalAlignment = Alignment.CenterVertically
            ) {

                Column(
                    modifier = Modifier.weight(1f)
                ) {

                    Text(
                        "Authenticators",
                        fontSize = 22.sp,
                        fontWeight = FontWeight.Bold
                    )

                    Text(
                        "${accounts.size} accounts connected",
                        fontSize = 12.sp,
                        color = Color.Gray
                    )
                }

                Surface(
                    shape = CircleShape,
                    color = OuthPrimary.copy(alpha = 0.12f)
                ) {

                    Text(
                        accounts.size.toString(),
                        modifier = Modifier.padding(
                            horizontal = 13.dp,
                            vertical = 7.dp
                        ),
                        color = OuthPrimary,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
        }

        if (accounts.isEmpty()) {

            item {

                Card(
                    shape = RoundedCornerShape(26.dp),
                    colors = CardDefaults.cardColors(
                        containerColor = OuthSurface
                    )
                ) {

                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(28.dp),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {

                        Box(
                            modifier = Modifier
                                .size(90.dp)
                                .clip(CircleShape)
                                .background(
                                    OuthPrimary.copy(alpha = 0.10f)
                                ),
                            contentAlignment = Alignment.Center
                        ) {

                            Icon(
                                Icons.Default.Key,
                                null,
                                tint = OuthPrimary,
                                modifier = Modifier.size(42.dp)
                            )
                        }

                        Spacer(Modifier.height(20.dp))

                        Text(
                            "Nothing here yet",
                            fontSize = 21.sp,
                            fontWeight = FontWeight.Bold
                        )

                        Spacer(Modifier.height(8.dp))

                        Text(
                            "Your authentication accounts will appear here. Add your first account to get started.",
                            color = Color.Gray,
                            fontSize = 13.sp,
                            lineHeight = 21.sp,
                            textAlign = TextAlign.Center
                        )

                        Spacer(Modifier.height(20.dp))

                        Button(
                            onClick = onAdd,
                            shape = RoundedCornerShape(15.dp)
                        ) {

                            Icon(Icons.Default.Add, null)

                            Spacer(Modifier.width(8.dp))

                            Text("Add your first account")
                        }
                    }
                }
            }

        } else {

            items(
                accounts,
                key = { it.name + it.issuer + it.secret }
            ) { account ->

                AccountCard(
                    account = account,
                    currentTime = currentTime,
                    copied = copiedAccount == account.name,
                    onCopy = onCopy,
                    onDelete = {
                        onDelete(account)
                    }
                )
            }
        }

        item {

            Card(
                colors = CardDefaults.cardColors(
                    containerColor = OuthSurface
                ),
                shape = RoundedCornerShape(19.dp)
            ) {

                Row(
                    modifier = Modifier.padding(16.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {

                    Icon(
                        Icons.Default.Security,
                        null,
                        tint = OuthSecondary
                    )

                    Spacer(Modifier.width(12.dp))

                    Column {

                        Text(
                            "Your codes stay on your device",
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 13.sp
                        )

                        Text(
                            "Encrypted local storage.",
                            color = Color.Gray,
                            fontSize = 11.sp
                        )
                    }
                }
            }
        }
    }
}

if (showAbout) {

    AlertDialog(
        onDismissRequest = {
            showAbout = false
        },
        icon = {
            Image(
                painter = painterResource(R.drawable.ic_launcher),
                contentDescription = null,
                modifier = Modifier.size(55.dp)
            )
        },
        title = {
            Text("OUTH Authenticator")
        },
        text = {
            Text(
                "Version 1.0\n\nSecure TOTP authentication.\n\nQR code importing is planned for a future update."
            )
        },
        confirmButton = {
            TextButton(
                onClick = {
                    showAbout = false
                }
            ) {
                Text("Close")
            }
        }
    )
}

}

// --------------------------------------------------
// ACCOUNT CARD
// --------------------------------------------------

@Composable
fun AccountCard(
account: Account,
currentTime: Long,
copied: Boolean,
onCopy: (String, String) -> Unit,
onDelete: () -> Unit
) {

val code = remember(
    account.secret,
    currentTime / 30000
) {
    try {
        generateTOTP(account.secret)
    } catch (e: Exception) {
        "------"
    }
}

val remaining = 30 -
    ((currentTime / 1000) % 30).toInt()

var menuExpanded by remember {
    mutableStateOf(false)
}

var showDelete by remember {
    mutableStateOf(false)
}

var expanded by rememberSaveable {
    mutableStateOf(false)
}

Card(
    modifier = Modifier
        .fillMaxWidth()
        .animateContentSize(),
    shape = RoundedCornerShape(25.dp),
    colors = CardDefaults.cardColors(
        containerColor = OuthSurface
    ),
    elevation = CardDefaults.cardElevation(
        defaultElevation = 2.dp
    )
) {

    Column(
        modifier = Modifier.padding(19.dp)
    ) {

        Row(
            verticalAlignment = Alignment.CenterVertically
        ) {

            Box(
                modifier = Modifier
                    .size(47.dp)
                    .clip(RoundedCornerShape(15.dp))
                    .background(OuthSurface2),
                contentAlignment = Alignment.Center
            ) {

                val logo = logoUrl(account.name)

                if (logo.isNotEmpty()) {

                    AsyncImage(
                        model = logo,
                        contentDescription = account.name,
                        modifier = Modifier
                            .size(30.dp)
                            .clip(RoundedCornerShape(8.dp))
                    )

                } else {

                    Icon(
                        Icons.Default.Security,
                        null,
                        tint = OuthPrimary
                    )
                }
            }

            Spacer(Modifier.width(13.dp))

            Column(
                modifier = Modifier.weight(1f)
            ) {

                Text(
                    account.name,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold
                )

                Text(
                    account.issuer,
                    fontSize = 12.sp,
                    color = Color.Gray
                )
            }

            Box {

                IconButton(
                    onClick = {
                        menuExpanded = true
                    }
                ) {
                    Icon(
                        Icons.Default.MoreVert,
                        null,
                        tint = Color.Gray
                    )
                }

                DropdownMenu(
                    expanded = menuExpanded,
                    onDismissRequest = {
                        menuExpanded = false
                    }
                ) {

                    DropdownMenuItem(
                        text = {
                            Text("Delete account")
                        },
                        leadingIcon = {
                            Icon(
                                Icons.Default.DeleteOutline,
                                null
                            )
                        },
                        onClick = {
                            menuExpanded = false
                            showDelete = true
                        }
                    )

                    DropdownMenuItem(
                        text = {
                            Text("Account details")
                        },
                        leadingIcon = {
                            Icon(
                                Icons.Default.Info,
                                null
                            )
                        },
                        onClick = {
                            menuExpanded = false
                            expanded = !expanded
                        }
                    )
                }
            }
        }

        Spacer(Modifier.height(22.dp))

        Row(
            verticalAlignment = Alignment.CenterVertically
        ) {

            Text(
                "${code.take(3)} ${code.drop(3)}",
                fontSize = 34.sp,
                fontWeight = FontWeight.ExtraBold,
                letterSpacing = 3.sp,
                modifier = Modifier.weight(1f)
            )

            FilledTonalIconButton(
                onClick = {
                    onCopy(code, account.name)
                }
            ) {

                AnimatedContent(
                    targetState = copied,
                    label = "copy"
                ) { isCopied ->

                    Icon(
                        if (isCopied) Icons.Default.Check
                        else Icons.Default.ContentCopy,
                        null
                    )
                }
            }
        }

        Spacer(Modifier.height(17.dp))

        Row(
            verticalAlignment = Alignment.CenterVertically
        ) {

            LinearProgressIndicator(
                progress = { remaining / 30f },
                modifier = Modifier
                    .weight(1f)
                    .height(5.dp)
                    .clip(CircleShape),
                color = if (remaining <= 5) {
                    MaterialTheme.colorScheme.error
                } else OuthPrimary,
                trackColor = OuthSurface2
            )

            Spacer(Modifier.width(12.dp))

            Text(
                "${remaining}s",
                color = if (remaining <= 5) {
                    MaterialTheme.colorScheme.error
                } else Color.Gray,
                fontSize = 12.sp,
                fontWeight = FontWeight.Bold
            )
        }

        AnimatedVisibility(
            visible = expanded,
            enter = fadeIn() + expandVertically(),
            exit = fadeOut() + shrinkVertically()
        ) {

            Column {

                Spacer(Modifier.height(17.dp))

                HorizontalDivider(
                    color = OuthSurface2
                )

                Spacer(Modifier.height(12.dp))

                Text(
                    "Authentication method",
                    fontSize = 11.sp,
                    color = Color.Gray
                )

                Text(
                    "TOTP · SHA-1 · 6 digits · 30 seconds",
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium
                )
            }
        }
    }
}

if (showDelete) {

    AlertDialog(
        onDismissRequest = {
            showDelete = false
        },
        icon = {
            Icon(
                Icons.Default.DeleteOutline,
                null,
                tint = MaterialTheme.colorScheme.error
            )
        },
        title = {
            Text("Remove account?")
        },
        text = {
            Text(
                "Are you sure you want to remove ${account.name}?"
            )
        },
        confirmButton = {
            TextButton(
                onClick = {
                    showDelete = false
                    onDelete()
                }
            ) {
                Text(
                    "Remove",
                    color = MaterialTheme.colorScheme.error
                )
            }
        },
        dismissButton = {
            TextButton(
                onClick = {
                    showDelete = false
                }
            ) {
                Text("Cancel")
            }
        }
    )
}

}

// --------------------------------------------------
// ADD ACCOUNT DIALOG
// --------------------------------------------------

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
    shape = RoundedCornerShape(27.dp),
    icon = {
        Icon(
            Icons.Default.Key,
            null,
            tint = OuthPrimary,
            modifier = Modifier.size(32.dp)
        )
    },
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

            Text(
                "Enter the secret provided by your service.",
                fontSize = 13.sp,
                color = Color.Gray
            )

            OutlinedTextField(
                value = name,
                onValueChange = {
                    name = it
                    if (issuer.isBlank()) issuer = it
                    error = ""
                },
                modifier = Modifier.fillMaxWidth(),
                label = {
                    Text("Service name")
                },
                placeholder = {
                    Text("GitHub")
                },
                singleLine = true,
                shape = RoundedCornerShape(15.dp),
                leadingIcon = {
                    Icon(Icons.Default.Business, null)
                }
            )

            OutlinedTextField(
                value = issuer,
                onValueChange = {
                    issuer = it
                },
                modifier = Modifier.fillMaxWidth(),
                label = {
                    Text("Account / issuer")
                },
                singleLine = true,
                shape = RoundedCornerShape(15.dp),
                leadingIcon = {
                    Icon(Icons.Default.Person, null)
                }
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
                modifier = Modifier.fillMaxWidth(),
                label = {
                    Text("Base32 secret")
                },
                placeholder = {
                    Text("JBSWY3DPEHPK3PXP")
                },
                singleLine = true,
                shape = RoundedCornerShape(15.dp),
                leadingIcon = {
                    Icon(Icons.Default.Lock, null)
                }
            )

            if (error.isNotEmpty()) {

                Text(
                    error,
                    color = MaterialTheme.colorScheme.error,
                    fontSize = 12.sp
                )
            }

            Surface(
                color = OuthPrimary.copy(alpha = 0.09f),
                shape = RoundedCornerShape(13.dp)
            ) {

                Row(
                    modifier = Modifier.padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {

                    Icon(
                        Icons.Default.Info,
                        null,
                        tint = OuthPrimary,
                        modifier = Modifier.size(18.dp)
                    )

                    Spacer(Modifier.width(9.dp))

                    Text(
                        "QR code importing is coming soon. Manual setup is available now.",
                        fontSize = 11.sp,
                        color = Color.Gray,
                        lineHeight = 17.sp
                    )
                }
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
                        "Enter a secret."
                    }

                    generateTOTP(secret)

                    onAdd(
                        Account(
                            name.trim(),
                            secret.trim(),
                            issuer.trim().ifBlank {
                                name.trim()
                            }
                        )
                    )

                } catch (e: Exception) {

                    error = e.message ?: "Invalid secret."
                }
            },
            shape = RoundedCornerShape(13.dp)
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
