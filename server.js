
const express = require('express');
const path = require('path');
const bcrypt = require('bcryptjs');
const session = require('express-session');
const MySQLStore = require('express-mysql-session')(session);

require('dotenv').config();

const db = require('./db');

const app = express();


// =========================
// MIDDLEWARE
// =========================

app.use(express.json());
app.use(express.urlencoded({ extended: true }));


// =========================
// SESSION CONFIGURATION
// =========================

app.set('trust proxy', 1);

const sessionStore = new MySQLStore({}, db);

app.use(session({
    secret: process.env.SESSION_SECRET,
    store: sessionStore,
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'lax',
        maxAge: 1000 * 60 * 60 * 2
    }
}));


// =========================
// HELPER: GET PHILIPPINES DATE
// =========================

function getPhilippinesDate() {
    const parts = new Intl.DateTimeFormat('en-CA', {
        timeZone: 'Asia/Manila',
        year: 'numeric',
        month: '2-digit',
        day: '2-digit'
    }).formatToParts(new Date());

    const year = parts.find(part => part.type === 'year').value;
    const month = parts.find(part => part.type === 'month').value;
    const day = parts.find(part => part.type === 'day').value;

    return `${year}-${month}-${day}`;
}


// =========================
// HELPER: VALIDATE DATE
// =========================

function isValidDateString(dateString) {
    if (typeof dateString !== 'string') {
        return false;
    }

    if (!/^\d{4}-\d{2}-\d{2}$/.test(dateString)) {
        return false;
    }

    const date = new Date(`${dateString}T00:00:00.000Z`);

    return (
        !Number.isNaN(date.getTime()) &&
        date.toISOString().slice(0, 10) === dateString
    );
}


// =========================
// PROTECTED PAGE ROUTES
// =========================

app.get('/dashboard.html', (req, res) => {
    if (!req.session.user) {
        return res.redirect('/');
    }

    res.sendFile(path.join(__dirname, 'public', 'dashboard.html'));
});


app.get('/mango-grading.html', (req, res) => {
    if (!req.session.user) {
        return res.redirect('/');
    }

    res.sendFile(path.join(__dirname, 'public', 'mango-grading.html'));
});


app.get('/mango-records.html', (req, res) => {
    if (!req.session.user) {
        return res.redirect('/');
    }

    res.sendFile(path.join(__dirname, 'public', 'mango-records.html'));
});


app.get('/harvest-alerts.html', (req, res) => {
    if (!req.session.user) {
        return res.redirect('/');
    }

    res.sendFile(path.join(__dirname, 'public', 'harvest-alerts.html'));
});


app.get('/mango-monitoring.html', (req, res) => {
    if (!req.session.user) {
        return res.redirect('/');
    }

    res.sendFile(path.join(__dirname, 'public', 'mango-monitoring.html'));
});


// REPORTS PAGE

app.get('/reports.html', (req, res) => {
    if (!req.session.user) {
        return res.redirect('/');
    }

    res.sendFile(path.join(__dirname, 'public', 'reports.html'));
});


// =========================
// DATABASE HEALTH CHECK
// =========================

app.get('/api/health', async (req, res) => {
    try {
        await db.query('SELECT 1');

        res.json({
            status: 'success',
            message: 'ManggaSense is running!',
            database: 'Connected to manggasense'
        });

    } catch (error) {
        console.error('Database health check error:', error);

        res.status(500).json({
            status: 'error',
            message: 'Database connection failed'
        });
    }
});


// =========================
// USER REGISTRATION
// =========================

app.post('/api/register', async (req, res) => {
    try {
        const { name, email, password, confirmPassword } = req.body;

        if (
            typeof name !== 'string' ||
            typeof email !== 'string' ||
            typeof password !== 'string' ||
            typeof confirmPassword !== 'string' ||
            !name.trim() ||
            !email.trim() ||
            !password ||
            !confirmPassword
        ) {
            return res.status(400).json({
                success: false,
                message: 'Please complete all required fields.'
            });
        }

        const cleanName = name.trim();
        const cleanEmail = email.trim().toLowerCase();

        if (cleanName.length > 100) {
            return res.status(400).json({
                success: false,
                message: 'Full name must not exceed 100 characters.'
            });
        }

        if (cleanEmail.length > 150) {
            return res.status(400).json({
                success: false,
                message: 'Email address is too long.'
            });
        }

        if (password.length < 8) {
            return res.status(400).json({
                success: false,
                message: 'Password must contain at least 8 characters.'
            });
        }

        if (password !== confirmPassword) {
            return res.status(400).json({
                success: false,
                message: 'Passwords do not match.'
            });
        }

        const [existingUsers] = await db.query(
            'SELECT id FROM users WHERE email = ?',
            [cleanEmail]
        );

        if (existingUsers.length > 0) {
            return res.status(409).json({
                success: false,
                message: 'This email address is already registered.'
            });
        }

        const passwordHash = await bcrypt.hash(password, 12);

        await db.query(
            `INSERT INTO users (name, email, password_hash)
             VALUES (?, ?, ?)`,
            [cleanName, cleanEmail, passwordHash]
        );

        res.status(201).json({
            success: true,
            message: 'Your account has been created successfully. You can now log in.'
        });

    } catch (error) {
        console.error('Registration error:', error);

        if (error.code === 'ER_DUP_ENTRY') {
            return res.status(409).json({
                success: false,
                message: 'This email address is already registered.'
            });
        }

        res.status(500).json({
            success: false,
            message: 'Registration failed. Please try again.'
        });
    }
});


// =========================
// USER LOGIN
// =========================

app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        if (
            typeof email !== 'string' ||
            typeof password !== 'string' ||
            !email.trim() ||
            !password
        ) {
            return res.status(400).json({
                success: false,
                message: 'Please enter your email and password.'
            });
        }

        const cleanEmail = email.trim().toLowerCase();

        const [users] = await db.query(
            'SELECT * FROM users WHERE email = ?',
            [cleanEmail]
        );

        if (users.length === 0) {
            return res.status(401).json({
                success: false,
                message: 'Invalid email or password.'
            });
        }

        const user = users[0];

        const passwordMatch = await bcrypt.compare(
            password,
            user.password_hash
        );

        if (!passwordMatch) {
            return res.status(401).json({
                success: false,
                message: 'Invalid email or password.'
            });
        }

        req.session.regenerate((error) => {
            if (error) {
                console.error('Session error:', error);

                return res.status(500).json({
                    success: false,
                    message: 'Unable to start your session.'
                });
            }

            req.session.user = {
                id: user.id,
                name: user.name,
                email: user.email,
                role: user.role
            };

            req.session.save((saveError) => {
                if (saveError) {
                    console.error('Session save error:', saveError);

                    return res.status(500).json({
                        success: false,
                        message: 'Unable to save your session.'
                    });
                }

                res.json({
                    success: true,
                    message: 'Login successful!',
                    user: req.session.user
                });
            });
        });

    } catch (error) {
        console.error('Login error:', error);

        res.status(500).json({
            success: false,
            message: 'Login failed. Please try again.'
        });
    }
});


// =========================
// CHECK CURRENT LOGIN SESSION
// =========================

app.get('/api/me', (req, res) => {
    if (!req.session.user) {
        return res.status(401).json({
            success: false,
            message: 'You are not logged in.'
        });
    }

    res.json({
        success: true,
        user: req.session.user
    });
});


// =========================
// SAVE MANGO GRADING RECORD
// =========================

app.post('/api/mango-grading', async (req, res) => {
    try {
        if (!req.session.user) {
            return res.status(401).json({
                success: false,
                message: 'Please log in to submit a mango grading record.'
            });
        }

        const {
            mango_variety,
            weight,
            maturity_level,
            skin_color,
            defects,
            quality_grade
        } = req.body;

        if (
            !mango_variety ||
            weight === undefined ||
            weight === null ||
            weight === '' ||
            !maturity_level ||
            !skin_color ||
            !quality_grade
        ) {
            return res.status(400).json({
                success: false,
                message: 'Please complete all required grading fields.'
            });
        }

        const cleanVariety = String(mango_variety).trim();
        const cleanMaturity = String(maturity_level).trim();
        const cleanSkinColor = String(skin_color).trim();
        const cleanGrade = String(quality_grade).trim();

        const mangoWeight = Number(weight);

        if (
            !cleanVariety ||
            !cleanMaturity ||
            !cleanSkinColor ||
            !cleanGrade ||
            cleanVariety.length > 100 ||
            !Number.isFinite(mangoWeight) ||
            mangoWeight <= 0 ||
            mangoWeight > 99999999
        ) {
            return res.status(400).json({
                success: false,
                message: 'Please enter valid mango grading information.'
            });
        }

        await db.query(
            `INSERT INTO mango_grading
            (user_id, mango_variety, weight, maturity_level, skin_color, defects, quality_grade)
            VALUES (?, ?, ?, ?, ?, ?, ?)`,
            [
                req.session.user.id,
                cleanVariety,
                mangoWeight,
                cleanMaturity,
                cleanSkinColor,
                defects ? String(defects).trim() : null,
                cleanGrade
            ]
        );

        res.status(201).json({
            success: true,
            message: 'Mango grading record saved successfully!'
        });

    } catch (error) {
        console.error('Mango grading error:', error);

        res.status(500).json({
            success: false,
            message: 'Unable to save mango grading record.'
        });
    }
});


// =========================
// GET MANGO GRADING RECORDS
// =========================

app.get('/api/mango-grading', async (req, res) => {
    try {
        if (!req.session.user) {
            return res.status(401).json({
                success: false,
                message: 'Please log in to view grading records.'
            });
        }

        const [records] = await db.query(
            `SELECT
                id,
                mango_variety,
                weight,
                maturity_level,
                skin_color,
                defects,
                quality_grade,
                created_at
            FROM mango_grading
            WHERE user_id = ?
            ORDER BY created_at DESC`,
            [req.session.user.id]
        );

        res.json({
            success: true,
            records: records
        });

    } catch (error) {
        console.error('Retrieve grading records error:', error);

        res.status(500).json({
            success: false,
            message: 'Unable to retrieve mango grading records.'
        });
    }
});


// =========================
// SAVE MANGO MONITORING RECORD
// =========================

app.post('/api/mango-monitoring', async (req, res) => {
    try {
        if (!req.session.user) {
            return res.status(401).json({
                success: false,
                message: 'Please log in to save a monitoring record.'
            });
        }

        const {
            mango_variety,
            tree_condition,
            growth_stage,
            observation_date,
            remarks
        } = req.body;

        if (
            !mango_variety ||
            !tree_condition ||
            !growth_stage ||
            !observation_date
        ) {
            return res.status(400).json({
                success: false,
                message: 'Please complete all required fields.'
            });
        }

        const cleanVariety = String(mango_variety).trim();
        const cleanCondition = String(tree_condition).trim();
        const cleanStage = String(growth_stage).trim();
        const cleanDate = String(observation_date).trim();
        const cleanRemarks = remarks ? String(remarks).trim() : null;

        if (
            !cleanVariety ||
            !cleanCondition ||
            !cleanStage ||
            cleanVariety.length > 100 ||
            cleanCondition.length > 50 ||
            cleanStage.length > 50 ||
            !isValidDateString(cleanDate)
        ) {
            return res.status(400).json({
                success: false,
                message: 'Please enter valid monitoring information.'
            });
        }

        await db.query(
            `INSERT INTO mango_monitoring
            (user_id, mango_variety, tree_condition, growth_stage, observation_date, remarks)
            VALUES (?, ?, ?, ?, ?, ?)`,
            [
                req.session.user.id,
                cleanVariety,
                cleanCondition,
                cleanStage,
                cleanDate,
                cleanRemarks
            ]
        );

        res.status(201).json({
            success: true,
            message: 'Monitoring record saved successfully!'
        });

    } catch (error) {
        console.error('Mango monitoring error:', error);

        res.status(500).json({
            success: false,
            message: 'Unable to save monitoring record.'
        });
    }
});


// =========================
// GET MANGO MONITORING RECORDS
// =========================

app.get('/api/mango-monitoring', async (req, res) => {
    try {
        if (!req.session.user) {
            return res.status(401).json({
                success: false,
                message: 'Please log in to view monitoring records.'
            });
        }

        const [records] = await db.query(
            `SELECT
                id,
                mango_variety,
                tree_condition,
                growth_stage,
                observation_date,
                remarks,
                created_at
            FROM mango_monitoring
            WHERE user_id = ?
            ORDER BY observation_date DESC, id DESC`,
            [req.session.user.id]
        );

        res.json({
            success: true,
            records: records
        });

    } catch (error) {
        console.error('Retrieve monitoring records error:', error);

        res.status(500).json({
            success: false,
            message: 'Unable to retrieve monitoring records.'
        });
    }
});


// =========================
// SAVE HARVEST RECORD
// =========================

app.post('/api/harvest-alerts', async (req, res) => {
    try {
        if (!req.session.user) {
            return res.status(401).json({
                success: false,
                message: 'Please log in to save a harvest record.'
            });
        }

        const { mango_variety, flowering_date } = req.body;

        if (
            typeof mango_variety !== 'string' ||
            typeof flowering_date !== 'string'
        ) {
            return res.status(400).json({
                success: false,
                message: 'Please complete all required fields.'
            });
        }

        const cleanVariety = mango_variety.trim();
        const cleanDate = flowering_date.trim();

        if (!cleanVariety || cleanVariety.length > 100) {
            return res.status(400).json({
                success: false,
                message: 'Please enter a valid mango variety.'
            });
        }

        if (!isValidDateString(cleanDate)) {
            return res.status(400).json({
                success: false,
                message: 'Please enter a valid flowering date.'
            });
        }

        // Reject flowering dates later than today's date in the Philippines.
        const today = getPhilippinesDate();

        if (cleanDate > today) {
            return res.status(400).json({
                success: false,
                message: 'Flowering date cannot be in the future.'
            });
        }

        // Estimate harvest 120 days after flowering.
        // This is a preliminary estimate, not a validated harvest recommendation.
        const floweringDate = new Date(`${cleanDate}T00:00:00.000Z`);

        const estimatedDate = new Date(floweringDate);
        estimatedDate.setUTCDate(estimatedDate.getUTCDate() + 120);

        const estimatedHarvestDate = estimatedDate.toISOString().slice(0, 10);

        // Always use the authenticated user's ID.
        // Never accept user_id from the browser request body.
        await db.query(
            `INSERT INTO harvest_records
            (user_id, mango_variety, flowering_date, estimated_harvest_date)
            VALUES (?, ?, ?, ?)`,
            [
                req.session.user.id,
                cleanVariety,
                cleanDate,
                estimatedHarvestDate
            ]
        );

        return res.status(201).json({
            success: true,
            message: 'Harvest record saved successfully!',
            estimated_harvest_date: estimatedHarvestDate
        });

    } catch (error) {
        console.error('Save harvest record error:', error);

        return res.status(500).json({
            success: false,
            message: 'Unable to save harvest record.'
        });
    }
});


// =========================
// GET CURRENT USER HARVEST RECORDS
// =========================

app.get('/api/harvest-alerts', async (req, res) => {
    try {
        if (!req.session.user) {
            return res.status(401).json({
                success: false,
                message: 'Please log in to view harvest records.'
            });
        }

        const [records] = await db.query(
            `SELECT
                id,
                mango_variety,
                flowering_date,
                estimated_harvest_date,
                created_at
             FROM harvest_records
             WHERE user_id = ?
             ORDER BY estimated_harvest_date ASC, id DESC`,
            [req.session.user.id]
        );

        return res.json({
            success: true,
            records
        });

    } catch (error) {
        console.error('Retrieve harvest records error:', error);

        return res.status(500).json({
            success: false,
            message: 'Unable to retrieve harvest records.'
        });
    }
});


// =========================
// USER LOGOUT
// =========================

app.post('/api/logout', (req, res) => {
    req.session.destroy((error) => {
        if (error) {
            console.error('Logout error:', error);

            return res.status(500).json({
                success: false,
                message: 'Unable to log out.'
            });
        }

        res.clearCookie('connect.sid');

        res.json({
            success: true,
            message: 'You have logged out successfully.'
        });
    });
});


// =========================
// SERVE PUBLIC FILES
// Keep this AFTER protected pages and API routes
// =========================

app.use(express.static(path.join(__dirname, 'public')));


// =========================
// START SERVER
// =========================

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
    console.log(`ManggaSense running at http://localhost:${PORT}`);
});
