package org.kysecurity.authenticator.pairing

/** What a signed push-address request says about the key that signed it. */
enum class KeyAnswer {
    HELD,
    /** Held too: only a key the server knows gets as far as the replay check. The address it sent was not taken. */
    REPLAYED,
    NOT_HELD,
    CLOCK_WRONG,
    UNKNOWN,
    /** The Keystore certainly can't sign with this key any more, so the server could not be asked. */
    KEY_GONE,
    CANCELLED,
    ;

    companion object {
        /** Only KyIdentity's own answers count; a proxy's or portal's is [UNKNOWN]. */
        fun of(response: ServerHttp.Response): KeyAnswer = when (response.status to response.errorCode) {
            204 to null -> HELD
            409 to "replayed_request" -> REPLAYED
            401 to "device_authentication_failed" -> NOT_HELD
            400 to "stale_request" -> CLOCK_WRONG
            else -> UNKNOWN
        }
    }
}

/**
 * Finds out which of a pairing's keys its server holds, by asking with each. A key is deleted only
 * when the server accepted another one for the same device, or refused every key of a pairing that
 * was never confirmed, under the device ID the server itself had named.
 */
class PairingCheck(
    private val store: PairingStore,
    private val push: PushStore,
    private val keys: DeviceKeys = DeviceSigningKey,
) {
    /** Ask with [account]'s key and tell the server [credential]; null when this phone has no push address to send. */
    class Question(val account: PairedAccount, val credential: PushCredential?, val pending: Boolean)

    sealed interface Outcome {
        /** [account] is stored and its key is the one the server holds. */
        class Confirmed(val account: PairedAccount) : Outcome
        /**
         * The server holds none of the keys. [kept]: a stored pairing is among them, and the person decides.
         * [otherStays]: the pending ones are gone, but another account's pairing with this server was not asked about and stays.
         */
        class NotPaired(val kept: Boolean, val otherStays: Boolean = false) : Outcome
        data object ClockWrong : Outcome
        data object KeyGone : Outcome
        data object Unclear : Outcome
        data object Cancelled : Outcome
    }

    /**
     * The keys that may be [deviceId]'s at pairing [id]'s server: the pending ones, newest first, then
     * the stored one. [first] goes before them all: the key whose push keys opened a request is most
     * likely the one the server holds, which saves a prompt. Empty when nothing is pending there.
     */
    fun questions(id: String, deviceId: String?, first: String? = null): List<Question> {
        val pending = store.pending(id).filter { it.deviceId == deviceId }.mapNotNull { it.paired() }
            .map { Question(it, push.pendingCredential(id, it.keyId), pending = true) }
        if (pending.isEmpty()) return emptyList()
        val stored = store.accounts().filter { it.id == id && it.deviceId == deviceId }
            .map { Question(it, push.currentCredential(id), pending = false) }
        return (pending + stored).sortedByDescending { it.account.keyId == first }
    }

    /** Whose stored pairing ends if the server holds a pending key among [questions]. */
    fun replaced(questions: List<Question>): List<OtherPerson> = questions.firstOrNull { it.pending }?.account
        ?.let { store.others(it.serverUrl, it.userId.orEmpty(), pending = false) }.orEmpty()

    /**
     * Asks [questions] in turn until one key is accepted or the answer is unclear. [ask] answers exactly
     * once, at any time. An answer that comes after a registration began, or after any pairing was
     * added, removed or replaced, is dropped and ends the check: it must neither bring back a removed
     * pairing nor delete the key of one that began after the check.
     * Asks nothing unless the person [agreed] to end exactly the pairings that are [replaced].
     */
    fun run(
        questions: List<Question>,
        ask: (Question, (KeyAnswer) -> Unit) -> Unit,
        agreed: List<OtherPerson> = emptyList(),
        done: (Outcome) -> Unit,
    ) {
        before = store.state()
        if (replaced(questions) != agreed) return done(Outcome.Cancelled)
        next(questions, 0, false, { question, answer ->
            ask(question) { said -> answer(if (undisturbed()) said else KeyAnswer.UNKNOWN) }
        }, done)
    }

    private var before: Any? = null

    /** Whether this check may go on: no registration began and no pairing changed since [run]. Look again after a prompt, before asking the server. */
    fun undisturbed(): Boolean = runCatching { store.state() }.getOrNull() == before

    private fun next(questions: List<Question>, index: Int, gone: Boolean, ask: (Question, (KeyAnswer) -> Unit) -> Unit, done: (Outcome) -> Unit) {
        val question = questions.getOrNull(index)
            ?: return done(if (gone) Outcome.KeyGone else refused(questions))
        ask(question) { answer ->
            when (answer) {
                KeyAnswer.HELD, KeyAnswer.REPLAYED ->
                    done(runCatching { confirm(question, answer == KeyAnswer.HELD) }.getOrDefault(Outcome.Unclear))
                KeyAnswer.NOT_HELD -> next(questions, index + 1, gone, ask, done)
                KeyAnswer.KEY_GONE -> next(questions, index + 1, true, ask, done)
                KeyAnswer.CLOCK_WRONG -> done(Outcome.ClockWrong)
                KeyAnswer.UNKNOWN -> done(Outcome.Unclear)
                KeyAnswer.CANCELLED -> done(Outcome.Cancelled)
            }
        }
    }

    private fun confirm(question: Question, addressTaken: Boolean): Outcome {
        val account = question.account
        if (!addressTaken) {
            // Neither returns unless it is stored: what follows drops the only other sign of it.
            if (question.pending) push.stagedUnacknowledged(account.id, account.keyId) else check(push.markRefreshPending(account.id))
        }
        if (question.pending) {
            store.save(account) { it.deviceId == account.deviceId }
        } else {
            store.dropPending(store.pending(account.id).filter { it.deviceId == account.deviceId }.map { it.keyId })
        }
        // Saved; the next start repeats what does not finish here.
        runCatching {
            cleanUp()
            if (addressTaken) question.credential?.let { push.markRegistered(account.id, it) }
        }
        return Outcome.Confirmed(account)
    }

    private fun refused(questions: List<Question>): Outcome {
        if (questions.any { !it.pending }) return Outcome.NotPaired(kept = true)
        return runCatching {
            val otherStays = store.accounts().any { it.id == questions.firstOrNull()?.account?.id }
            store.dropPending(questions.map { it.account.keyId })
            runCatching { cleanUp() }
            Outcome.NotPaired(kept = false, otherStays)
        }.getOrDefault(Outcome.Unclear)
    }

    private fun cleanUp() = PairingAttempt(store, push, keys).cleanUp()
}
