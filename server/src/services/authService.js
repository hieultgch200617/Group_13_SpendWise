const pool = require('../config/db');
const bcrypt = require('bcryptjs');
const { OAuth2Client } = require('google-auth-library');

const emailVerificationModel = require('../models/emailVerificationModel');
const { sendVerificationCode } = require('../utils/mailer');
const { HttpError, conflict } = require('../utils/httpError');
const {
    CODE_TTL_MINUTES,
    MAX_ATTEMPTS,
    RESEND_COOLDOWN_SECONDS,
    generateCode,
    hashCode,
    codesMatch
} = require('../utils/verificationCode');

const registerUser = async (username, email, password) => {
    const passwordHash = await bcrypt.hash(password, 10);

    const [result] = await pool.execute(
        `INSERT INTO users (username, email, password_hash, role)
         VALUES (?, ?, ?, 'user')`,
        [username, email, passwordHash]
    );

    return result.insertId;
};

const findUserByEmail = async (email) => {
    const [rows] = await pool.execute(
        'SELECT * FROM users WHERE email = ?',
        [email]
    );

    return rows[0];
};

const findUserByUsername = async (username) => {
    const [rows] = await pool.execute(
        'SELECT id FROM users WHERE username = ?',
        [username]
    );

    return rows[0];
};

const findUserById = async (id) => {
    const [rows] = await pool.execute(
        `SELECT id, username, email, role, status, created_at,
                (password_hash IS NOT NULL) AS has_password
         FROM users WHERE id = ?`,
        [id]
    );

    return rows[0] ? { ...rows[0], has_password: Boolean(rows[0].has_password) } : rows[0];
};

// ---------- Google sign-in ----------

let googleClient = null;

// Check the ID token the browser got from Google and return its verified details
const verifyGoogleToken = async (idToken) => {
    const clientId = process.env.GOOGLE_CLIENT_ID;

    if (!clientId) {
        throw new HttpError(503, 'Google sign-in is not configured on the server.');
    }

    if (typeof idToken !== 'string' || !idToken) {
        throw new HttpError(400, 'Google credential is required.');
    }

    googleClient = googleClient || new OAuth2Client(clientId);

    let payload;

    try {
        const ticket = await googleClient.verifyIdToken({
            idToken,
            audience: clientId
        });
        payload = ticket.getPayload();
    } catch (error) {
        throw new HttpError(401, 'Google sign-in failed. Please try again.');
    }

    if (!payload || !payload.sub || !payload.email || !payload.email_verified) {
        throw new HttpError(401, 'Your Google email address is not verified.');
    }

    return {
        googleId: payload.sub,
        email: payload.email.trim().toLowerCase(),
        name: payload.name || ''
    };
};

// Build a username that is valid (3-50 characters) and not used yet
const makeUniqueUsername = async (name, email) => {
    const cleaned = (name || email.split('@')[0])
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 40);
    const base = cleaned.length >= 3 ? cleaned : `user${cleaned}`;

    let candidate = base;

    for (let attempt = 0; attempt < 10; attempt += 1) {
        if (!(await findUserByUsername(candidate))) {
            return candidate;
        }

        candidate = `${base}${Math.floor(1000 + Math.random() * 9000)}`;
    }

    return `${base}${Date.now()}`.slice(0, 50);
};

// Sign in with Google: find the account by Google id, else link it to the
// account with the same (Google-verified) email, else create a new one.
// Returns the full user row, or throws an HttpError.
const loginWithGoogle = async (idToken) => {
    const { googleId, email, name } = await verifyGoogleToken(idToken);

    let [rows] = await pool.execute('SELECT * FROM users WHERE google_id = ?', [googleId]);
    let user = rows[0];

    if (!user) {
        user = await findUserByEmail(email);

        if (user) {
            await pool.execute(
                'UPDATE users SET google_id = ? WHERE id = ? AND google_id IS NULL',
                [googleId, user.id]
            );
        }
    }

    if (!user) {
        const username = await makeUniqueUsername(name, email);

        try {
            const [result] = await pool.execute(
                `INSERT INTO users (username, email, password_hash, google_id, role)
                 VALUES (?, ?, NULL, ?, 'user')`,
                [username, email, googleId]
            );

            [rows] = await pool.execute('SELECT * FROM users WHERE id = ?', [result.insertId]);
            user = rows[0];
        } catch (error) {
            if (error.code === 'ER_DUP_ENTRY') {
                throw conflict('Could not create your account. Please try again.');
            }

            throw error;
        }
    }

    if (user.status !== 'active') {
        throw new HttpError(403, 'Your account has been disabled.');
    }

    return user;
};

// ---------- Email verification ----------

// Mail problems (bad SMTP settings, unreachable server) are reported as one clear error
const deliverCode = async (email, username, code) => {
    try {
        await sendVerificationCode(email, username, code, CODE_TTL_MINUTES);
    } catch (error) {
        console.error('Could not send verification email:', error.message);
        throw new HttpError(502, 'Could not send the verification email. Please try again later.');
    }
};

// Step 1 of sign up: check the details, store them as pending and email a code.
// No user is created yet.
const startRegistration = async (username, email, password) => {
    if (await findUserByEmail(email)) {
        throw conflict('This email is already registered.');
    }

    if (await findUserByUsername(username)) {
        throw conflict('This username is already taken.');
    }

    const pending = await emailVerificationModel.findByEmail(email);

    if (pending && pending.seconds_since_sent < RESEND_COOLDOWN_SECONDS) {
        throw new HttpError(
            429,
            `Please wait ${RESEND_COOLDOWN_SECONDS - pending.seconds_since_sent} seconds before requesting a new code.`
        );
    }

    const code = generateCode();
    const passwordHash = await bcrypt.hash(password, 10);

    await emailVerificationModel.upsert({
        email,
        username,
        passwordHash,
        codeHash: hashCode(email, code),
        ttlMinutes: CODE_TTL_MINUTES
    });

    await deliverCode(email, username, code);
};

const resendCode = async (email) => {
    const pending = await emailVerificationModel.findByEmail(email);

    if (!pending) {
        throw new HttpError(404, 'No pending sign up for this email. Please register again.');
    }

    if (pending.seconds_since_sent < RESEND_COOLDOWN_SECONDS) {
        throw new HttpError(
            429,
            `Please wait ${RESEND_COOLDOWN_SECONDS - pending.seconds_since_sent} seconds before requesting a new code.`
        );
    }

    const code = generateCode();

    await emailVerificationModel.replaceCode(
        email,
        hashCode(email, code),
        CODE_TTL_MINUTES
    );

    await deliverCode(email, pending.username, code);
};

// Step 2 of sign up: check the code and create the real account
const verifyRegistration = async (email, code) => {
    const pending = await emailVerificationModel.findByEmail(email);

    if (!pending) {
        throw new HttpError(404, 'No pending sign up for this email. Please register again.');
    }

    if (pending.is_expired) {
        await emailVerificationModel.remove(email);
        throw new HttpError(400, 'The code has expired. Please register again.');
    }

    if (pending.attempts >= MAX_ATTEMPTS) {
        await emailVerificationModel.remove(email);
        throw new HttpError(429, 'Too many incorrect attempts. Please register again.');
    }

    if (!/^\d{6}$/.test(String(code)) || !codesMatch(email, code, pending.code_hash)) {
        await emailVerificationModel.incrementAttempts(email);
        throw new HttpError(400, 'Incorrect verification code.');
    }

    let userId;

    try {
        const [result] = await pool.execute(
            `INSERT INTO users (username, email, password_hash, role)
             VALUES (?, ?, ?, 'user')`,
            [pending.username, pending.email, pending.password_hash]
        );

        userId = result.insertId;
    } catch (error) {
        // Someone took the username or email while this sign up was pending
        if (error.code === 'ER_DUP_ENTRY') {
            await emailVerificationModel.remove(email);
            throw conflict('This email or username is already registered. Please register again.');
        }

        throw error;
    }

    await emailVerificationModel.remove(email);

    return userId;
};

module.exports = {
    startRegistration,
    resendCode,
    verifyRegistration,
    registerUser,
    loginWithGoogle,
    findUserByEmail,
    findUserByUsername,
    findUserById
};