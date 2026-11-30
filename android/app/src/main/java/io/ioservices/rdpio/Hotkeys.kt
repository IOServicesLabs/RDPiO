package io.ioservices.rdpio

/**
 * The keyboard shortcuts as the app tells them: the connect screen's list and
 * the reminder when a stream starts. One place, so the two can't drift apart
 * (the keys themselves are handled in StreamActivity.handleKey).
 */
object Hotkeys {
    /** The full list, for the connect screen: the keys, and what they do. */
    val LIST = listOf(
        "Ctrl+Shift+M" to "Lock the mouse (games)",
        "Ctrl+Shift+O" to "Game mode / office mode",
        "Ctrl+Shift+S" to "Stats",
        "Ctrl+Shift+Tab" to "Switch session",
        "Ctrl+Shift+Q" to "Disconnect",
        "Shift+Esc" to "The menu",
        "Ctrl+Alt+End" to "Ctrl+Alt+Del on the PC",
    )

    /** The short reminder shown over a starting stream. */
    const val REMINDER =
        "Ctrl+Shift+M locks the mouse · Ctrl+Shift+Tab switches session · Ctrl+Shift+Q disconnects · " +
            "the round button or Shift+Esc opens the menu (drag it anywhere)"
}
