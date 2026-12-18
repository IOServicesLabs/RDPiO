package io.ioservices.rdpio

import android.app.Activity
import android.app.AlertDialog
import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.content.res.Configuration
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Rect
import android.graphics.Typeface
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.graphics.drawable.StateListDrawable
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.text.InputType
import android.text.method.PasswordTransformationMethod
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.inputmethod.EditorInfo
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.Switch
import android.widget.TextView
import kotlin.concurrent.thread

/** The connect screen: saved PCs, and the form for a new one. */
class MainActivity : Activity() {
    private lateinit var host: EditText
    private lateinit var port: EditText
    private lateinit var password: EditText
    private lateinit var remember: Switch
    private lateinit var office: Switch
    private lateinit var fps: Spinner
    private lateinit var resolution: Spinner
    private lateinit var scale: Spinner
    private lateinit var codec: Spinner
    private lateinit var connect: Button
    private lateinit var message: TextView
    private lateinit var saved: LinearLayout
    private lateinit var resume: Button
    private lateinit var updateBanner: LinearLayout
    private lateinit var versionText: TextView
    private lateinit var cloud: LinearLayout
    private lateinit var formTitle: TextView
    /** The form's seldom-changed settings (port, frame rate, sizes, codec), folded away. */
    private lateinit var more: Fold
    /** The centred column of cards (its width follows the window: see [onConfigurationChanged]). */
    private lateinit var content: LinearLayout

    /** Counts [fill]s: a password unsealed for an earlier one isn't put in the form. */
    private var fillSeq = 0

    /** The saved PC being signed in to (its [key]), and the one whose sign-in failed, with why. */
    private var going: String? = null
    private var failed: Pair<String, String>? = null

    /** Windows 365: the signed-in account ("" when not), its Cloud PCs, and what's happening. */
    private var cloudUser = ""
    /** (name, key: an imported one's, else ""). */
    private var cloudPcs = listOf<Pair<String, String>>()
    private var cloudStatus = ""
    private var cloudError = ""

    private var fpsChoices = listOf(0)
    private val resolutionChoices = listOf(100, 80, 64, 50)
    private var scaleChoices = listOf(0)
    private var codecChoices = listOf("auto")
    private var busy = false

    /** In-app GitHub APK updater state. */
    private var appVersion = ""
    private var availableUpdate: Updater.Release? = null
    private var updateDismissed = false
    private var updateInstalling = false
    private var updateProgress = -1
    private var updateStatus = ""
    private var updateError = ""
    private var updateStatusView: TextView? = null
    private var updateProgressView: ProgressBar? = null
    private var pendingInstallAfterPermission = false

    private val ink get() = getColor(R.color.ink)
    private val panel get() = getColor(R.color.panel)
    private val line get() = getColor(R.color.line)
    private val textColor get() = getColor(R.color.text)
    private val muted get() = getColor(R.color.muted)
    private val accent get() = getColor(R.color.accent)
    private val danger get() = getColor(R.color.danger)

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

    private companion object {
        const val SIGN_IN = 2
        const val IMPORT = 3
        const val DEFAULT_PORT = 47998
        val MEDIUM: Typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
    }

    /** A part of a card that opens and closes under its heading. */
    private class Fold(val view: View, val open: (Boolean) -> Unit)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Native.setDataDir(filesDir.path)
        val (w, h) = Screen.size(this)
        val maxHz = Screen.maxRefresh(this)
        fpsChoices = listOf(0) + listOf(144, 120, 90, 60, 30).filter { it < maxHz }
        scaleChoices = listOf(0, 100, 125, 150, 175, 200, 225, 250)
        val hw = Native.codecs().split(',').filter { it.isNotBlank() }
        codecChoices = listOf("auto") + hw
        val version = packageManager.getPackageInfo(packageName, 0).versionName ?: ""
        appVersion = version
        Updater.cleanup(this)

        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(24), dp(16), dp(28))
        }
        content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(contentWidth(), ViewGroup.LayoutParams.WRAP_CONTENT)
        }
        column.gravity = Gravity.CENTER_HORIZONTAL
        column.addView(content)

        // The mark and the name, and what this screen can show.
        content.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            addView(Glyph(context, ink, MARK).apply {
                background = rounded(accent, 10)
                setPadding(dp(7), dp(7), dp(7), dp(7))
            }, LinearLayout.LayoutParams(dp(40), dp(40)))
            addView(TextView(context).apply {
                text = "rdpio"
                textSize = 28f
                typeface = MEDIUM
                setTextColor(textColor)
                setPadding(dp(12), 0, 0, 0)
            }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            versionText = TextView(context).apply {
                text = version
                textSize = 13f
                setTextColor(muted)
                background = pressed()
                setPadding(dp(8), dp(6), dp(8), dp(6))
                isClickable = true
                isFocusable = true
                setOnClickListener { checkForUpdates(manual = true) }
            }
            addView(versionText)
        })
        content.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(14), 0, dp(14))
            addView(chip("$w×$h"))
            addView(chip("$maxHz Hz"))
            addView(chip(hw.joinToString(" · ").uppercase().ifEmpty { "no hardware decoder" }))
        })

        updateBanner = card().apply { visibility = View.GONE }
        content.addView(updateBanner)

        resume = Button(this).apply {
            isAllCaps = false
            textSize = 16f
            typeface = MEDIUM
            setTextColor(ink)
            background = pressable(accent, 12)
            stateListAnimator = null
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52)).apply { bottomMargin = dp(12) }
            visibility = View.GONE
            setOnClickListener { startActivity(Intent(this@MainActivity, StreamActivity::class.java)) }
        }
        content.addView(resume)

        saved = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        content.addView(saved)

        val form = card()
        content.addView(form)
        formTitle = title("Connect to a PC")
        form.addView(formTitle)
        form.addView(label("PC"))
        host = field("Name or address (Tailscale, LAN)", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI)
        form.addView(host)
        form.addView(label("Hyper password"))
        password = field("Set on the PC with rdpio --hyper-set-password", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD).apply {
            imeOptions = EditorInfo.IME_ACTION_GO
            setOnEditorActionListener { _, id, _ -> if (id == EditorInfo.IME_ACTION_GO) { go(null); true } else false }
        }
        form.addView(revealable(password))
        remember = switch("Remember the password", true)
        form.addView(remember)
        office = switch("Office mode (crisp text, 60 fps) instead of game mode", false)
        form.addView(office)

        val settings = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        settings.addView(label("Port"))
        port = field("$DEFAULT_PORT", InputType.TYPE_CLASS_NUMBER).apply { setText("$DEFAULT_PORT") }
        settings.addView(port)
        settings.addView(label("Frame rate"))
        fps = spinner(fpsChoices.map { if (it == 0) "This screen's fastest ($maxHz Hz)" else "$it fps" })
        settings.addView(fps)
        settings.addView(label("PC display size"))
        resolution = spinner(resolutionChoices.map { pct -> "${w * pct / 100}×${h * pct / 100}" + if (pct == 100) " (this screen)" else "" })
        settings.addView(resolution)
        settings.addView(TextView(this).apply {
            text = "What the PC renders at. To send fewer pixels on a slow connection use Menu → Game/Office resolution (Auto by default)."
            setTextColor(muted)
            textSize = 12f
            setPadding(0, dp(6), 0, 0)
        })
        settings.addView(label("Text size on the PC"))
        scale = spinner(scaleChoices.map { if (it == 0) "Automatic (${Screen.autoScale(this)}%)" else "$it%" })
        settings.addView(scale)
        settings.addView(label("Video codec"))
        codec = spinner(codecChoices.map { if (it == "auto") "Automatic" else it.uppercase() })
        settings.addView(codec)
        more = fold("More settings", settings, accent)
        form.addView(more.view)

        connect = Button(this).apply {
            text = "Connect"
            isAllCaps = false
            textSize = 16f
            typeface = MEDIUM
            setTextColor(ink)
            background = pressable(accent, 12)
            stateListAnimator = null
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52)).apply { topMargin = dp(12) }
            setOnClickListener { go(null) }
        }
        form.addView(connect)
        message = TextView(this).apply {
            setTextColor(danger)
            textSize = 14f
            background = rounded(danger and 0x00FFFFFF or 0x1F000000, 10)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(12) }
            visibility = View.GONE
        }
        form.addView(message)

        cloud = card()
        content.addView(cloud)

        val help = card()
        content.addView(help)
        help.addView(fold("Set up the PC", TextView(this).apply {
            text = "Install rdpio on the PC and its Hyper service (rdpio --hyper-service-install, once, as admin), " +
                "then set the password with rdpio --hyper-set-password. The PC and this app should run the same rdpio version ($version)."
            setTextColor(muted)
            textSize = 13f
            setLineSpacing(dp(3).toFloat(), 1f)
            setPadding(0, 0, 0, dp(6))
        }, textColor).view)
        help.addView(fold("Keyboard shortcuts", LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            Hotkeys.LIST.forEach { (keys, does) -> addView(shortcut(keys, does)) }
            setPadding(0, 0, 0, dp(4))
        }, textColor).view)

        // Under the system's bars and around the on-screen keyboard by hand
        // (Android 15 draws every app edge to edge, where the keyboard no
        // longer resizes the window: it covered the password and Connect).
        window.setDecorFitsSystemWindows(false)
        setContentView(ScrollView(this).apply {
            setBackgroundColor(ink)
            isFillViewport = true
            addView(column)
            setOnApplyWindowInsetsListener { v, insets ->
                val i = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
                v.setPadding(i.left, i.top, i.right, i.bottom)
                // (The keyboard came up: what's being typed in, and a little
                // of what follows it, stays in sight.)
                v.post {
                    currentFocus?.let { f -> f.requestRectangleOnScreen(Rect(0, 0, f.width, f.height + dp(72)), false) }
                }
                WindowInsets.CONSUMED
            }
        })
        showSaved()
        Store.load(this).firstOrNull()?.let { fill(it) }
        cloudUser = CloudStore.user(this)
        CloudStore.imported(this).forEach { Native.w365Import(it) }
        // (The kept refresh token is unsealed on the sign-in thread.)
        if (CloudStore.hasRefresh(this)) signIn(null, true) else showCloud()
        // Silently check GitHub Releases for a newer Android APK on launch.
        checkForUpdates(manual = false)
    }

    /** The cards' width: 560 dp, or the window's less a margin when narrower. */
    private fun contentWidth() = dp(560).coerceAtMost(resources.displayMetrics.widthPixels - dp(32))

    /**
     * Turned, resized or a keyboard attached (handled here, see the manifest):
     * the views reflow by themselves; only the cards' fixed width is redone.
     */
    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        val lp = content.layoutParams
        val width = contentWidth()
        if (lp.width != width) {
            lp.width = width
            content.layoutParams = lp
        }
    }

    override fun onResume() {
        super.onResume()
        showSaved()
        val open = Native.sessions().split(',').filter { it.isNotEmpty() }
        resume.visibility = if (open.isEmpty()) View.GONE else View.VISIBLE
        resume.text = "Back to " + open.joinToString(" / ") { if (it == "w365") "Windows 365" else "the Hyper stream" }
        intent?.getStringExtra("ended")?.let { why ->
            intent.removeExtra("ended")
            if (!why.startsWith("closed")) showMessage("Stream ended: $why")
        }
        // If we just came back from "Allow from this source", resume the update automatically.
        if (pendingInstallAfterPermission) {
            pendingInstallAfterPermission = false
            val rel = availableUpdate
            if (rel != null && packageManager.canRequestPackageInstalls()) {
                startUpdateInstall(rel)
            }
        }
    }

    private fun checkForUpdates(manual: Boolean) {
        if (updateInstalling) return
        if (manual) {
            updateDismissed = false
            updateError = ""
            versionText.text = "Checking…"
        }
        val ver = appVersion
        thread(name = "apk-update-check") {
            val result = runCatching { Updater.check(ver) }
            runOnUiThread {
                if (isDestroyed) return@runOnUiThread
                versionText.text = appVersion
                result.onSuccess { rel ->
                    availableUpdate = rel
                    if (rel != null) {
                        updateDismissed = false
                        updateError = ""
                        showUpdateBanner()
                    } else if (manual) {
                        versionText.text = "Up to date ($appVersion)"
                        versionText.postDelayed({ if (!isDestroyed) versionText.text = appVersion }, 2500)
                    }
                }.onFailure { err ->
                    if (manual) {
                        updateError = err.message ?: "Couldn't check for updates"
                        showUpdateBanner()
                    }
                }
            }
        }
    }

    private fun startUpdateInstall(rel: Updater.Release) {
        if (updateInstalling) return
        if (!packageManager.canRequestPackageInstalls()) {
            pendingInstallAfterPermission = true
            updateStatus = "Allow \"Install unknown apps\" for rdpio, then return here."
            updateError = ""
            showUpdateBanner()
            val intent = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:$packageName"))
            runCatching { startActivity(intent) }.onFailure {
                pendingInstallAfterPermission = false
                updateError = "Open Android Settings → Apps → rdpio → Install unknown apps."
                showUpdateBanner()
            }
            return
        }
        updateInstalling = true
        updateProgress = 0
        updateError = ""
        updateStatus = "Downloading rdpio ${rel.version}… 0%"
        showUpdateBanner()
        val ver = appVersion
        thread(name = "apk-update-install") {
            Updater.downloadAndInstall(
                context = this,
                currentVersion = ver,
                release = rel,
                onProgress = { pct ->
                    runOnUiThread {
                        if (!isDestroyed && updateInstalling) {
                            updateProgress = pct
                            updateStatus = "Downloading rdpio ${rel.version}… $pct%"
                            updateStatusView?.text = updateStatus
                            updateProgressView?.let { pb ->
                                pb.isIndeterminate = false
                                pb.progress = pct
                            }
                        }
                    }
                },
                onStatus = { status ->
                    runOnUiThread {
                        if (!isDestroyed && updateInstalling) {
                            updateProgress = -1
                            updateStatus = status
                            updateStatusView?.text = status
                            updateProgressView?.isIndeterminate = true
                        }
                    }
                },
                onResult = { res ->
                    runOnUiThread {
                        if (isDestroyed) return@runOnUiThread
                        updateInstalling = false
                        updateProgress = -1
                        updateStatus = ""
                        res.onFailure { err ->
                            if (err !is Updater.CancelledException) {
                                updateError = err.message ?: "Update failed"
                            }
                        }
                        showUpdateBanner()
                    }
                },
            )
        }
    }

    private fun showUpdateBanner() {
        val rel = availableUpdate
        updateStatusView = null
        updateProgressView = null
        if ((rel == null && updateError.isEmpty()) || updateDismissed) {
            updateBanner.visibility = View.GONE
            return
        }
        updateBanner.removeAllViews()
        updateBanner.visibility = View.VISIBLE
        if (rel != null) {
            updateBanner.addView(title("Update available · ${rel.version}"))
            val sub = when {
                updateError.isNotEmpty() -> updateError
                updateStatus.isNotEmpty() -> updateStatus
                else -> "A newer rdpio Android build is ready on GitHub."
            }
            val tv = TextView(this).apply {
                text = sub
                textSize = 13f
                setTextColor(if (updateError.isNotEmpty()) danger else muted)
                setPadding(0, dp(2), 0, dp(10))
            }
            updateStatusView = tv
            updateBanner.addView(tv)
            if (updateInstalling) {
                val pb = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
                    max = 100
                    isIndeterminate = updateProgress < 0
                    if (updateProgress >= 0) progress = updateProgress
                    progressTintList = ColorStateList.valueOf(accent)
                    indeterminateTintList = ColorStateList.valueOf(accent)
                    layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(6))
                }
                updateProgressView = pb
                updateBanner.addView(pb)
            } else {
                updateBanner.addView(LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    addView(Button(context).apply {
                        text = "Update now"
                        isAllCaps = false
                        textSize = 14f
                        typeface = MEDIUM
                        setTextColor(ink)
                        background = pressable(accent, 10)
                        stateListAnimator = null
                        setPadding(dp(18), dp(8), dp(18), dp(8))
                        setOnClickListener { startUpdateInstall(rel) }
                    }, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(44)).apply { marginEnd = dp(16) })
                    addView(link("Later") {
                        updateDismissed = true
                        showUpdateBanner()
                    })
                })
            }
        } else {
            updateBanner.addView(TextView(this).apply {
                text = updateError
                textSize = 13f
                setTextColor(danger)
            })
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
    }

    private fun key(pc: Pc) = "${pc.host}:${pc.port}"

    private fun showSaved() {
        saved.removeAllViews()
        val pcs = Store.load(this)
        formTitle.text = if (pcs.isEmpty()) "Connect to a PC" else "Another PC"
        if (pcs.isEmpty()) return
        saved.addView(label("Your PCs").apply { setPadding(dp(4), 0, 0, dp(8)) })
        pcs.forEach { pc ->
            val why = failed?.takeIf { it.first == key(pc) }?.second
            val about = listOfNotNull(
                if (pc.office) "Office mode" else "Game mode",
                if (pc.password.isNotEmpty()) "password saved" else "asks for the password",
                if (pc.port != DEFAULT_PORT) "port ${pc.port}" else null,
            ).joinToString(" · ")
            val edit = {
                AlertDialog.Builder(this)
                    .setTitle(pc.host)
                    .setItems(arrayOf("Edit", "Forget")) { _, which ->
                        if (which == 0) {
                            fill(pc)
                            host.requestFocus()
                        } else {
                            Store.forget(this, pc)
                            showSaved()
                        }
                    }
                    .show()
                Unit
            }
            saved.addView(
                row(
                    name = pc.host,
                    about = when {
                        going == key(pc) -> "Signing in…"
                        why != null -> why
                        else -> about
                    },
                    aboutColor = if (why != null && going != key(pc)) danger else muted,
                    fill = panel,
                    working = going == key(pc),
                    more = edit,
                ) {
                    if (pc.password.isNotEmpty()) fill(pc) { go(pc) } else {
                        fill(pc)
                        password.requestFocus()
                    }
                }.apply {
                    (layoutParams as LinearLayout.LayoutParams).bottomMargin = dp(8)
                },
            )
        }
    }

    /**
     * The form from [pc]. A saved password is unsealed off the UI thread (a
     * Keystore round trip) and put in when it's ready, then [then] runs; a
     * newer fill meanwhile wins.
     */
    private fun fill(pc: Pc, then: (() -> Unit)? = null) {
        val seq = ++fillSeq
        host.setText(pc.host)
        port.setText(pc.port.toString())
        password.setText("")
        remember.isChecked = true
        office.isChecked = pc.office
        fps.setSelection(fpsChoices.indexOf(pc.fps).coerceAtLeast(0))
        resolution.setSelection(resolutionChoices.indexOf(pc.resolution).coerceAtLeast(0))
        scale.setSelection(scaleChoices.indexOf(pc.scale).coerceAtLeast(0))
        codec.setSelection(codecChoices.indexOf(pc.codec).coerceAtLeast(0))
        // (Settings that aren't the usual ones are shown, not folded away.)
        more.open(pc.port != DEFAULT_PORT || pc.fps != 0 || pc.resolution != 100 || pc.scale != 0 || pc.codec != "auto")
        if (pc.password.isEmpty()) {
            then?.invoke()
            return
        }
        thread(name = "unseal") {
            val pw = Secret.open(pc.password)
            runOnUiThread {
                if (seq != fillSeq || isDestroyed) return@runOnUiThread
                password.setText(pw ?: "")
                then?.invoke()
            }
        }
    }

    /** Sign in with the form (or [saved]'s settings), then open the stream. */
    private fun go(saved: Pc?) {
        if (busy) return
        val h = host.text.toString().trim()
        val pw = password.text.toString()
        if (h.isEmpty()) return showMessage("Enter the PC's name or address.")
        if (pw.isEmpty()) return showMessage("Enter the Hyper password.")
        val pc = Pc(
            host = h,
            port = port.text.toString().toIntOrNull() ?: DEFAULT_PORT,
            password = if (remember.isChecked) Secret.seal(pw) else "",
            office = office.isChecked,
            fps = fpsChoices[fps.selectedItemPosition.coerceAtLeast(0)],
            resolution = resolutionChoices[resolution.selectedItemPosition.coerceAtLeast(0)],
            scale = scaleChoices[scale.selectedItemPosition.coerceAtLeast(0)],
            codec = codecChoices[codec.selectedItemPosition.coerceAtLeast(0)],
        )
        val (sw, sh) = Screen.size(this)
        // (Even sizes: the encoder works in 2x2 blocks of colour.)
        val w = sw * pc.resolution / 100 and 1.inv()
        val ht = sh * pc.resolution / 100 and 1.inv()
        val hz = if (pc.fps == 0) Screen.maxRefresh(this) else pc.fps
        val sc = if (pc.scale == 0) Screen.autoScale(this) else pc.scale
        busy = true
        connect.isEnabled = false
        connect.alpha = 0.6f
        connect.text = "Signing in…"
        message.visibility = View.GONE
        // (A saved PC says so itself: the form may be off the screen.)
        going = saved?.let { key(it) }
        failed = null
        showSaved()
        thread(name = "sign-in") {
            val err = Native.connect(pc.host, pc.port, pw, w, ht, hz, sc, pc.office, pc.codec)
            runOnUiThread {
                busy = false
                connect.isEnabled = true
                connect.alpha = 1f
                connect.text = "Connect"
                going = null
                if (err.isEmpty()) {
                    Store.remember(this, pc)
                    showSaved()
                    startActivity(Intent(this, StreamActivity::class.java).putExtra("fps", hz).putExtra("host", pc.host))
                } else {
                    if (err.contains("wrong Hyper password") && saved != null) {
                        Store.remember(this, saved.copy(password = ""))
                        password.setText("")
                    }
                    if (saved != null) failed = key(saved) to err
                    showSaved()
                    showMessage(err)
                }
            }
        }
    }

    // ---- Windows 365 ----

    @Deprecated("Activity result")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == IMPORT && resultCode == RESULT_OK && data != null) return importFiles(data)
        if (requestCode != SIGN_IN || data == null) return
        val code = data.getStringExtra("code")
        if (code != null) signIn(code, false) else {
            cloudError = data.getStringExtra("error") ?: "Sign-in cancelled."
            showCloud()
        }
    }

    /**
     * Sign in with a code from [SignInActivity], or again with the kept
     * refresh token (code null: unsealed here, off the UI thread); then list
     * the Cloud PCs.
     */
    private fun signIn(code: String?, refresh: Boolean) {
        cloudStatus = "Signing in…"
        cloudError = ""
        showCloud()
        thread(name = "w365-sign-in") {
            val token = code ?: CloudStore.refresh(this)
            if (token == null) {
                // (The kept token couldn't be unsealed: as with none kept.)
                runOnUiThread {
                    cloudStatus = ""
                    showCloud()
                }
                return@thread
            }
            val r = Native.w365SignIn(token, refresh).split('\n')
            if (r[0] != "ok") {
                runOnUiThread {
                    cloudStatus = ""
                    cloudError = r.getOrElse(1) { "Sign-in failed." }
                    if (refresh) cloudError = "Sign in again: $cloudError"
                    showCloud()
                }
                return@thread
            }
            val user = r.getOrElse(1) { "" }
            CloudStore.signedIn(this, user, r.getOrElse(2) { "" })
            runOnUiThread {
                cloudUser = user
                listCloud()
            }
        }
    }

    /** List the Cloud PCs (the imported ones, else the feed's). */
    private fun listCloud() {
        cloudStatus = "Finding your Cloud PCs…"
        cloudError = ""
        showCloud()
        thread(name = "w365-list") {
            val l = Native.w365List().split('\n')
            runOnUiThread {
                cloudStatus = ""
                if (l[0] == "ok") {
                    cloudPcs = l.drop(1).filter { it.isNotBlank() }.map { it.substringBefore('\t') to it.substringAfter('\t', "") }
                    if (cloudPcs.isEmpty()) cloudError = "No Cloud PCs on this account."
                } else {
                    cloudPcs = emptyList()
                    cloudError = l.getOrElse(1) { "Couldn't list the Cloud PCs." }
                }
                showCloud()
            }
        }
    }

    /** Cloud PCs from `.rdp` files (or the Windows App's cache files) the user picked. */
    private fun importFiles(data: Intent) {
        val uris = data.clipData?.let { c -> (0 until c.itemCount).map { c.getItemAt(it).uri } } ?: listOfNotNull(data.data)
        val bad = mutableListOf<String>()
        uris.forEach { uri ->
            val bytes = try {
                contentResolver.openInputStream(uri)?.use { it.readBytes() }
            } catch (_: Exception) {
                null
            }
            val r = bytes?.let { Native.w365Import(it).split('\n') }
            if (bytes != null && r?.getOrNull(0) == "ok") CloudStore.saveImported(this, r[1], bytes)
            else bad += r?.getOrNull(1) ?: "couldn't read the file"
        }
        listCloud()
        if (bad.isNotEmpty()) showMessage("Not imported: " + bad.distinct().joinToString("; "))
    }

    /** The Cloud PC being connected to (its place in [cloudPcs]), or -1. */
    private var cloudGoing = -1

    private fun showCloud() {
        cloud.removeAllViews()
        cloud.addView(title("Windows 365"))
        if (cloudUser.isEmpty() && cloudStatus.isEmpty()) {
            cloud.addView(note("Your Cloud PCs, with this tablet's mic and camera."))
            cloud.addView(button("Sign in") {
                @Suppress("DEPRECATION")
                startActivityForResult(Intent(this, SignInActivity::class.java), SIGN_IN)
            })
        } else {
            if (cloudUser.isNotEmpty()) cloud.addView(note(cloudUser))
            // (Whether one is kept, not unsealed: that's a Keystore round trip.)
            val keptPassword = CloudStore.hasPassword(this)
            cloudPcs.forEachIndexed { i, (name, key) ->
                val forget = if (key.isEmpty()) null else {
                    {
                        AlertDialog.Builder(this)
                            .setTitle(name)
                            .setItems(arrayOf("Forget")) { _, _ ->
                                Native.w365Forget(key)
                                CloudStore.forgetImported(this, key)
                                listCloud()
                            }
                            .show()
                        Unit
                    }
                }
                cloud.addView(
                    row(
                        name = name,
                        about = if (cloudGoing == i) "Connecting…" else if (keptPassword) "password saved" else "asks for the password",
                        aboutColor = muted,
                        fill = ink,
                        working = cloudGoing == i,
                        more = forget,
                    ) { connectCloud(i, name) }.apply {
                        (layoutParams as LinearLayout.LayoutParams).topMargin = dp(8)
                    },
                )
            }
            if (cloudStatus.isEmpty()) {
                cloud.addView(LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    setPadding(0, dp(8), 0, 0)
                    addView(link("Import .rdp file") {
                        val pick = Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                            .setType("*/*").putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
                        @Suppress("DEPRECATION")
                        startActivityForResult(pick, IMPORT)
                    })
                    addView(link("Sign out") {
                        Native.w365SignOut()
                        CloudStore.signOut(this@MainActivity)
                        cloudUser = ""
                        cloudPcs = emptyList()
                        cloudError = ""
                        showCloud()
                    })
                })
            }
        }
        // (A connect under way is told on its own row.)
        if (cloudStatus.isNotEmpty() && cloudGoing < 0) cloud.addView(note(cloudStatus).apply { setPadding(0, dp(10), 0, 0) })
        if (cloudError.isNotEmpty()) cloud.addView(TextView(this).apply {
            text = cloudError
            setTextColor(danger)
            textSize = 14f
            setPadding(0, dp(12), 0, 0)
        })
    }

    /**
     * The Cloud PC's sign-in needs the account's password (RDSTLS): the kept
     * one (unsealed off the UI thread), or ask.
     */
    private fun connectCloud(index: Int, name: String) {
        if (busy) return
        if (!CloudStore.hasPassword(this)) return askCloudPassword(index, name)
        thread(name = "unseal") {
            val kept = CloudStore.password(this)
            runOnUiThread {
                // (A second tap meanwhile: the first one's connect wins.)
                if (busy || isDestroyed) return@runOnUiThread
                if (kept != null) startCloud(index, name, kept, true) else askCloudPassword(index, name)
            }
        }
    }

    private fun askCloudPassword(index: Int, name: String) {
        val pw = field("Password for $cloudUser", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD)
        val keep = switch("Remember the password", true)
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(8), dp(20), 0)
            addView(pw)
            addView(keep)
        }
        AlertDialog.Builder(this)
            .setTitle(name)
            .setView(box)
            .setPositiveButton("Connect") { _, _ ->
                val p = pw.text.toString()
                if (p.isNotEmpty()) {
                    if (keep.isChecked) CloudStore.rememberPassword(this, p)
                    startCloud(index, name, p, keep.isChecked)
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun startCloud(index: Int, name: String, password: String, kept: Boolean) {
        val (sw, sh) = Screen.size(this)
        busy = true
        cloudGoing = index
        cloudStatus = "Connecting to $name…"
        cloudError = ""
        showCloud()
        Native.setDesktopScale(Screen.cloudScale(this))
        thread(name = "w365-connect") {
            val err = Native.w365Connect(index, password, sw and 1.inv(), sh and 1.inv())
            runOnUiThread {
                busy = false
                cloudGoing = -1
                cloudStatus = ""
                if (err.isEmpty()) {
                    showCloud()
                    startActivity(Intent(this, StreamActivity::class.java).putExtra("fps", 60).putExtra("host", name))
                } else {
                    // A refused password isn't kept (the next tap asks again).
                    if (kept && Regex("password|logon|credential|denied", RegexOption.IGNORE_CASE).containsMatchIn(err)) {
                        CloudStore.rememberPassword(this, null)
                    }
                    cloudError = err
                    showCloud()
                }
            }
        }
    }

    private fun note(s: String) = TextView(this).apply {
        text = s
        setTextColor(muted)
        textSize = 14f
        setPadding(0, 0, 0, dp(4))
    }

    private fun button(s: String, f: () -> Unit) = Button(this).apply {
        text = s
        isAllCaps = false
        textSize = 16f
        typeface = MEDIUM
        setTextColor(ink)
        background = pressable(accent, 12)
        stateListAnimator = null
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52)).apply { topMargin = dp(12) }
        setOnClickListener { f() }
    }

    private fun showMessage(s: String) {
        message.text = s
        message.visibility = View.VISIBLE
    }

    // ---- Small view helpers ----

    private fun rounded(fill: Int, radiusDp: Int, stroke: Int? = null) = GradientDrawable().apply {
        setColor(fill)
        cornerRadius = dp(radiusDp).toFloat()
        stroke?.let { setStroke(dp(1), it) }
    }

    /** [rounded], answering a press (and the keyboard's focus) with a ripple inside its corners. */
    private fun pressable(fill: Int, radiusDp: Int, stroke: Int? = null): Drawable =
        RippleDrawable(ColorStateList.valueOf(0x33FFFFFF), rounded(fill, radiusDp, stroke), rounded(Color.WHITE, radiusDp))

    /** A press answered with no shape of its own (a line of text, an icon). */
    private fun pressed(): Drawable = RippleDrawable(ColorStateList.valueOf(0x33FFFFFF), null, rounded(Color.WHITE, 8))

    private fun card() = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = rounded(panel, 14, line)
        setPadding(dp(18), dp(16), dp(18), dp(18))
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(12) }
    }

    /** A card's heading. */
    private fun title(s: String) = TextView(this).apply {
        text = s
        textSize = 17f
        typeface = MEDIUM
        setTextColor(textColor)
    }

    private fun label(s: String) = TextView(this).apply {
        text = s
        textSize = 12f
        setTextColor(muted)
        isAllCaps = true
        letterSpacing = 0.06f
        setPadding(0, dp(14), 0, dp(6))
    }

    /** A fact about this screen, in a pill. */
    private fun chip(s: String) = TextView(this).apply {
        text = s
        textSize = 12f
        setTextColor(muted)
        background = rounded(panel, 20, line)
        setPadding(dp(10), dp(4), dp(10), dp(4))
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginEnd = dp(6) }
    }

    /** A line of text that does something. */
    private fun link(s: String, f: () -> Unit) = TextView(this).apply {
        text = s
        textSize = 14f
        typeface = MEDIUM
        setTextColor(accent)
        gravity = Gravity.CENTER_VERTICAL
        minHeight = dp(44)
        background = pressed()
        isClickable = true
        isFocusable = true
        // (Its text in line with the card's; the press reaches a little wider.)
        setPadding(dp(8), 0, dp(8), 0)
        layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            marginStart = -dp(8)
            marginEnd = dp(16)
        }
        setOnClickListener { f() }
    }

    /**
     * A PC to connect to: its picture, its [name] and a line [about] it; tapped,
     * [connect]. [working] shows it's being connected to; [more] (the three
     * dots, or a long press) is what else can be done with it.
     */
    private fun row(name: String, about: String, aboutColor: Int, fill: Int, working: Boolean, more: (() -> Unit)?, connect: () -> Unit) =
        LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = pressable(fill, 12, line)
            minimumHeight = dp(68)
            setPadding(dp(14), dp(10), dp(6), dp(10))
            layoutParams = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            isClickable = true
            isFocusable = true
            addView(Glyph(context, accent, MONITOR).apply {
                background = rounded(if (fill == panel) ink else panel, 10, line)
                setPadding(dp(8), dp(8), dp(8), dp(8))
            }, LinearLayout.LayoutParams(dp(40), dp(40)))
            addView(LinearLayout(context).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(14), 0, dp(8), 0)
                addView(TextView(context).apply {
                    text = name
                    textSize = 17f
                    setTextColor(textColor)
                    isSingleLine = true
                    ellipsize = android.text.TextUtils.TruncateAt.END
                })
                addView(TextView(context).apply {
                    text = about
                    textSize = 13f
                    setTextColor(aboutColor)
                    setPadding(0, dp(2), 0, 0)
                })
            }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            when {
                working -> addView(ProgressBar(context, null, android.R.attr.progressBarStyleSmall).apply {
                    indeterminateTintList = ColorStateList.valueOf(accent)
                }, LinearLayout.LayoutParams(dp(20), dp(20)).apply { marginEnd = dp(14) })
                more != null -> addView(Glyph(context, muted, DOTS).apply {
                    background = pressed()
                    setPadding(dp(12), dp(12), dp(12), dp(12))
                    contentDescription = "More for $name"
                    isClickable = true
                    isFocusable = true
                    setOnClickListener { more() }
                }, LinearLayout.LayoutParams(dp(48), dp(48)))
            }
            setOnClickListener { connect() }
            if (more != null) setOnLongClickListener {
                more()
                true
            }
        }

    /** [body] under a heading that opens and closes it (closed to begin with). */
    private fun fold(heading: String, body: View, color: Int): Fold {
        val chevron = Glyph(this, color, CHEVRON)
        body.visibility = View.GONE
        val head = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = dp(48)
            background = pressed()
            isClickable = true
            isFocusable = true
            addView(TextView(context).apply {
                text = heading
                textSize = 15f
                typeface = MEDIUM
                setTextColor(color)
            }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
            addView(chevron, LinearLayout.LayoutParams(dp(24), dp(24)))
        }
        val open = { on: Boolean ->
            body.visibility = if (on) View.VISIBLE else View.GONE
            chevron.animate().rotation(if (on) 180f else 0f).setDuration(140)
            Unit
        }
        head.setOnClickListener { open(body.visibility != View.VISIBLE) }
        return Fold(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(head)
            addView(body)
        }, open)
    }

    /** A shortcut: its keys, and what they do. */
    private fun shortcut(keys: String, does: String) = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(0, dp(4), 0, dp(4))
        addView(TextView(context).apply {
            text = keys
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setTextColor(textColor)
            background = rounded(ink, 6, line)
            setPadding(dp(8), dp(4), dp(8), dp(4))
        })
        addView(TextView(context).apply {
            text = does
            textSize = 13f
            setTextColor(muted)
            setPadding(dp(12), 0, 0, 0)
        }, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
    }

    private fun field(hint: String, type: Int) = EditText(this).apply {
        this.hint = hint
        inputType = type
        isSingleLine = true
        textSize = 16f
        setTextColor(textColor)
        setHintTextColor(muted and 0x00FFFFFF or 0x99000000.toInt())
        // (Lit while it's the one being typed in.)
        background = StateListDrawable().apply {
            addState(intArrayOf(android.R.attr.state_focused), rounded(ink, 10, accent))
            addState(intArrayOf(), rounded(ink, 10, line))
        }
        minHeight = dp(48)
        setPadding(dp(12), dp(10), dp(12), dp(10))
    }

    /** A password [field] with Show / Hide at its end. */
    private fun revealable(field: EditText) = FrameLayout(this).apply {
        field.setPadding(field.paddingLeft, field.paddingTop, dp(68), field.paddingBottom)
        addView(field, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        addView(TextView(context).apply {
            text = "Show"
            textSize = 13f
            typeface = MEDIUM
            setTextColor(accent)
            gravity = Gravity.CENTER
            background = pressed()
            isClickable = true
            setOnClickListener {
                val hidden = field.transformationMethod != null
                field.transformationMethod = if (hidden) null else PasswordTransformationMethod.getInstance()
                text = if (hidden) "Hide" else "Show"
                field.setSelection(field.text.length)
            }
        }, FrameLayout.LayoutParams(dp(60), dp(40), Gravity.END or Gravity.CENTER_VERTICAL).apply { marginEnd = dp(4) })
    }

    private fun switch(s: String, on: Boolean) = Switch(this).apply {
        text = s
        isChecked = on
        textSize = 14f
        setTextColor(textColor)
        minHeight = dp(48)
        setPadding(0, dp(6), 0, 0)
    }

    private fun spinner(items: List<String>) = Spinner(this).apply {
        adapter = ArrayAdapter(context, android.R.layout.simple_spinner_dropdown_item, items)
        background = pressable(ink, 10, line)
        minimumHeight = dp(48)
        setPadding(dp(4), dp(2), dp(4), dp(2))
        onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(p: AdapterView<*>?, v: View?, pos: Int, id: Long) {
                (v as? TextView)?.setTextColor(textColor)
            }
            override fun onNothingSelected(p: AdapterView<*>?) {}
        }
    }
}

/**
 * A small drawn icon (the app has no icon font or image files): [draw] paints
 * in a 24×24 box with a round-ended 1.8 line, scaled to the view less its
 * padding.
 */
private class Glyph(context: Context, color: Int, private val draw: (Canvas, Paint) -> Unit) : View(context) {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        this.color = color
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }

    override fun onDraw(c: Canvas) {
        val w = width - paddingLeft - paddingRight
        val h = height - paddingTop - paddingBottom
        val s = minOf(w, h) / 24f
        c.save()
        c.translate(paddingLeft + (w - 24 * s) / 2, paddingTop + (h - 24 * s) / 2)
        c.scale(s, s)
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = 1.8f
        draw(c, paint)
        c.restore()
    }
}

/** A screen on its stand. */
private val MONITOR = { c: Canvas, p: Paint ->
    c.drawRoundRect(3f, 4.5f, 21f, 16.5f, 2f, 2f, p)
    c.drawLine(12f, 16.5f, 12f, 19.5f, p)
    c.drawLine(8f, 19.5f, 16f, 19.5f, p)
}

/** Three dots, one over the other: more. */
private val DOTS = { c: Canvas, p: Paint ->
    p.style = Paint.Style.FILL
    for (y in listOf(6f, 12f, 18f)) c.drawCircle(12f, y, 1.6f, p)
}

/** An arrowhead pointing down (turned to point up when what's under it is open). */
private val CHEVRON = { c: Canvas, p: Paint ->
    c.drawLine(7f, 10f, 12f, 15f, p)
    c.drawLine(12f, 15f, 17f, 10f, p)
}

/** The io mark: a bar and a ring (as the app's icon). */
private val MARK = { c: Canvas, p: Paint ->
    p.style = Paint.Style.FILL
    c.drawRoundRect(4.5f, 5f, 8.3f, 19f, 0.6f, 0.6f, p)
    p.style = Paint.Style.STROKE
    p.strokeWidth = 3.4f
    c.drawCircle(15.6f, 12f, 4.9f, p)
}
