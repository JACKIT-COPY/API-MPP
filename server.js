const express = require("express");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const axios = require("axios");
const dotenv = require("dotenv");
const multer = require("multer");
const { createClient } = require("@supabase/supabase-js");
const rateLimit = require("express-rate-limit");
const crypto = require('crypto');
const { env } = require("process");
const cron = require('node-cron');

// At the top, add imports
const { Server } = require('socket.io');
const xss = require('xss');  // For sanitizing user input

dotenv.config();

const emailService = require('./emailService');
emailService.initEmailService();

const app = express();
const port = process.env.PORT || 3000;
// Previous backend URL: https://api-mpp.onrender.com
const apiBaseUrl = (process.env.API_BASE_URL || "https://api-mpp-h5gq.onrender.com").replace(/\/+$/, "");
const secretKey = process.env.JWT_SECRET || "your-secret-key";
const supabase = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_KEY);
const upload = multer({ storage: multer.memoryStorage() });

// Rate limiting for upload endpoints
const uploadLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 100, // Limit to 100 requests per window
    message: "Too many upload requests, please try again later.",
});

app.use(express.json());
app.use(cors());

const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: { rejectUnauthorized: false },
});

// function generateSecurityCredential() {
//     const password = process.env.MPESA_INITIATOR_PASSWORD;
//     const publicKey = process.env.MPESA_PUBLIC_KEY;

//     // Validate environment variables
//     if (!password || !publicKey) {
//         console.error('Missing environment variables:', {
//             hasPassword: !!password,
//             hasPublicKey: !!publicKey
//         });
//         throw new Error('Missing MPESA_INITIATOR_PASSWORD or MPESA_PUBLIC_KEY in environment variables');
//     }

//     try {
//         // Normalize public key: ensure consistent line breaks and remove extra whitespace
//         const normalizedKey = publicKey
//             .replace(/\r\n|\r/g, '\n') // Normalize line endings
//             .replace(/\n\s+/g, '\n')   // Remove extra spaces after newlines
//             .trim();

//         // Validate PEM format
//         if (!normalizedKey.startsWith('-----BEGIN PUBLIC KEY-----') || !normalizedKey.endsWith('-----END PUBLIC KEY-----')) {
//             console.error('Invalid public key format:', {
//                 keySnippet: normalizedKey.substring(0, 50),
//                 keyLength: normalizedKey.length
//             });
//             throw new Error('Public key is not in valid PEM format');
//         }

//         // Create buffer from password
//         const buffer = Buffer.from(password);

//         // Encrypt using RSA public key
//         const encrypted = crypto.publicEncrypt({
//             key: normalizedKey,
//             padding: crypto.constants.RSA_PKCS1_PADDING
//         }, buffer);

//         const securityCredential = encrypted.toString('base64');
//         console.log('✅ Security credential generated successfully');
//         return securityCredential;
//     } catch (error) {
//         console.error('Security Credential Generation Error:', {
//             message: error.message,
//             stack: error.stack,
//             keySnippet: publicKey.substring(0, 50),
//             keyLength: publicKey.length,
//             nodeVersion: process.version
//         });
//         throw new Error(`Failed to generate security credential: ${error.message}`);
//     }
// }

// module.exports = generateSecurityCredential;

// Health check endpoint
app.get("/health", async (req, res) => {
    try {
        await pool.query("SELECT 1");
        res.json({ status: "ok", database: "connected" });
    } catch (error) {
        console.error("Health check error:", error);
        res.status(500).json({ status: "error", database: "disconnected", details: error.message });
    }
});

// Database connection and table setup
pool.connect((err) => {
    if (err) {
        console.error("Failed to connect to Supabase:", err.message);
        return;
    }
    console.log("Connected to Supabase");

    // Create user_moderation_seq
    pool.query(`
        CREATE SEQUENCE IF NOT EXISTS user_moderation_seq
        START WITH 1
        INCREMENT BY 1
    `).then(() => console.log("User moderation sequence ready"))
      .catch(err => console.error("Error creating user_moderation_seq:", err));

// Users table with role and is_creator columns
    pool.query(`
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            name VARCHAR(100) NOT NULL,
            email VARCHAR(100) UNIQUE,
            password VARCHAR(100) NOT NULL,
            moderator_id VARCHAR(50),
            moderator VARCHAR(50),
            bio TEXT,
            categories TEXT[] DEFAULT '{}',
            user_moderation_id VARCHAR(50),
            role VARCHAR(20) DEFAULT 'user',
            is_creator BOOLEAN DEFAULT FALSE
        )
    `).then(() => console.log("Users table ready"))
      .catch(err => console.error("Error creating users table:", err));

    // Password resets table
    pool.query(`
        CREATE TABLE IF NOT EXISTS password_resets (
            id SERIAL PRIMARY KEY,
            user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            token VARCHAR(64) UNIQUE NOT NULL,
            expires_at TIMESTAMP NOT NULL
        )
    `).then(() => console.log("Password resets table ready"))
      .catch(err => console.error("Error creating password resets table:", err));

    // Ensure token has unique constraint (migration for existing databases)
    pool.query(`
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'password_resets_user_id_key') THEN
                ALTER TABLE password_resets ADD CONSTRAINT password_resets_user_id_key UNIQUE (user_id);
            END IF;
        END
        $$;
    `).then(() => console.log("Password resets unique constraint ensured"))
      .catch(err => console.error("Error ensuring unique constraint:", err));

    // Add is_creator column to users if it doesn't exist
    pool.query(`
        ALTER TABLE users
        ADD COLUMN IF NOT EXISTS is_creator BOOLEAN DEFAULT FALSE
    `).then(() => console.log("Users table migration for is_creator complete"))
      .catch(err => console.error("Error migrating users table:", err));

    pool.query(`
        ALTER TABLE users
        ADD COLUMN IF NOT EXISTS badges TEXT[] DEFAULT '{}'
    `).then(() => console.log("Users table migration for badges complete"))
      .catch(err => console.error("Error migrating users badges:", err));
      

    // Posts table with status column
    pool.query(`
        CREATE TABLE IF NOT EXISTS posts (
            id SERIAL PRIMARY KEY,
            user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            type VARCHAR(50) NOT NULL,
            title VARCHAR(255),
            caption TEXT,
            tags TEXT[] DEFAULT '{}',
            images JSONB DEFAULT '[]',
            created_at TIMESTAMP DEFAULT NOW(),
            expires_at TIMESTAMP GENERATED ALWAYS AS (created_at + INTERVAL '20 days') STORED,
            is_draft BOOLEAN DEFAULT FALSE,
            is_premium BOOLEAN DEFAULT FALSE,
            scheduled_at TIMESTAMP,
            visibility VARCHAR(50) DEFAULT 'public',
            views INTEGER DEFAULT 0,
            video_url TEXT,
            audio_url TEXT,
            duration VARCHAR(10),
            read_time INTEGER,
            shares INTEGER DEFAULT 0,
            status VARCHAR(20) DEFAULT 'pending'
        )
    `).then(() => pool.query(`
        ALTER TABLE posts
            ADD COLUMN IF NOT EXISTS extended_days INTEGER NOT NULL DEFAULT 0;
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM pg_attribute
                WHERE attrelid = 'posts'::regclass AND attname = 'expires_at' AND attgenerated <> ''
            ) THEN
                ALTER TABLE posts ALTER COLUMN expires_at DROP EXPRESSION;
            END IF;
        END $$;
        ALTER TABLE posts
            ALTER COLUMN expires_at SET DEFAULT (NOW() + INTERVAL '30 days');
        UPDATE posts SET expires_at = created_at + INTERVAL '30 days'
        WHERE extended_days = 0 AND expires_at <> created_at + INTERVAL '30 days';
    `)).then(() => console.log("Posts table ready with 30-day expiry"))
      .catch(err => console.error("Error creating posts table:", err));

      // Creators Page table
pool.query(`
    CREATE TABLE IF NOT EXISTS creators_page (
        user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        profile_image TEXT,
        bio TEXT,
        socials JSONB DEFAULT '{}',
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
`).then(() => console.log("Creators Page table ready"))
  .catch(err => console.error("Error creating creators_page table:", err));

// Add bio and updated_at columns to creators_page if they don't exist
pool.query(`
    ALTER TABLE creators_page
    ADD COLUMN IF NOT EXISTS bio TEXT,
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
`).then(() => console.log("Creators Page table migration for bio and updated_at complete"))
  .catch(err => console.error("Error migrating creators_page table:", err));

    // Subscriptions table
    pool.query(`
        CREATE TABLE IF NOT EXISTS subscriptions (
            id SERIAL PRIMARY KEY,
            user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            creator_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            plan VARCHAR(50) NOT NULL,
            start_date DATE NOT NULL DEFAULT CURRENT_DATE,
            end_date DATE NOT NULL,
            amount INTEGER,
            payment_method VARCHAR(50),
            mpesa_transaction_id VARCHAR(50),
            payment_status VARCHAR(20) DEFAULT 'pending'
        )
    `).then(() => console.log("Subscriptions table ready"))
      .catch(err => console.error("Error creating subscriptions table:", err));

    //       removed constraint      // UNIQUE(user_id, creator_id)

    // Add payment_status column if missing
    pool.query(`
        ALTER TABLE subscriptions
        ADD COLUMN IF NOT EXISTS payment_status VARCHAR(20) DEFAULT 'pending'
    `).then(() => console.log("Subscriptions table migration for payment_status complete"))
      .catch(err => console.error("Error migrating subscriptions table:", err));

    // Likes table
    pool.query(`
        CREATE TABLE IF NOT EXISTS likes (
            id SERIAL PRIMARY KEY,
            user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
            created_at TIMESTAMP DEFAULT NOW(),
            UNIQUE(user_id, post_id)
        )
    `).then(() => console.log("Likes table ready"))
      .catch(err => console.error("Error creating likes table:", err));

    // Comments table
    pool.query(`
        CREATE TABLE IF NOT EXISTS comments (
            id SERIAL PRIMARY KEY,
            user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
            content TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT NOW()
        )
    `).then(() => console.log("Comments table ready"))
      .catch(err => console.error("Error creating comments table:", err));

    // Bookmarks table
    pool.query(`
        CREATE TABLE IF NOT EXISTS bookmarks (
            id SERIAL PRIMARY KEY,
            user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
            created_at TIMESTAMP DEFAULT NOW(),
            UNIQUE(user_id, post_id)
        )
    `).then(() => console.log("Bookmarks table ready"))
      .catch(err => console.error("Error creating bookmarks table:", err));

    // Views table
    pool.query(`
        CREATE TABLE IF NOT EXISTS views (
            id SERIAL PRIMARY KEY,
            user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
            created_at TIMESTAMP DEFAULT NOW(),
            UNIQUE(user_id, post_id)
        )
    `).then(() => console.log("Views table ready"))
      .catch(err => console.error("Error creating views table:", err));

    // Reports table
    pool.query(`
        CREATE TABLE IF NOT EXISTS reports (
            id SERIAL PRIMARY KEY,
            post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
            creator_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            reporter_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            reason VARCHAR(50) NOT NULL,
            message TEXT,
            timestamp TIMESTAMP NOT NULL,
            status VARCHAR(20) DEFAULT 'pending',
            created_at TIMESTAMP DEFAULT NOW(),
            UNIQUE (post_id, reporter_id)
        )
    `).then(() => console.log("Reports table ready"))
      .catch(err => console.error("Error creating reports table:", err));

    // Create index for reports table
    pool.query(`
        CREATE INDEX IF NOT EXISTS idx_reports_post_id ON reports(post_id);
        CREATE INDEX IF NOT EXISTS idx_reports_reporter_id ON reports(reporter_id);
        CREATE INDEX IF NOT EXISTS idx_reports_status ON reports(status);
    `).then(() => console.log("Reports table indexes ready"))
      .catch(err => console.error("Error creating reports table indexes:", err));

    // Moderation Comments table
    pool.query(`
        CREATE TABLE IF NOT EXISTS moderation_comments (
            id SERIAL PRIMARY KEY,
            post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
            moderator_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            comment TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT NOW()
        )
    `).then(() => console.log("Moderation comments table ready"))
      .catch(err => console.error("Error creating moderation_comments table:", err));

      // Transactions table
    pool.query(`
        CREATE TABLE IF NOT EXISTS transactions (
            id SERIAL PRIMARY KEY,
            creator_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            type VARCHAR(20) NOT NULL CHECK (type IN ('subscription', 'payout')),
            amount NUMERIC(10,2) NOT NULL,
            status VARCHAR(20) NOT NULL CHECK (status IN ('pending', 'completed', 'failed')),
            transaction_id VARCHAR(50),
            description TEXT,
            created_at TIMESTAMP DEFAULT NOW()
        )
    `).then(() => console.log("Transactions table ready"))
      .catch(err => console.error("Error creating transactions table:", err));

    // Payout Settings table
    pool.query(`
        CREATE TABLE IF NOT EXISTS payout_settings (
            creator_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
            payment_method VARCHAR(50) NOT NULL CHECK (payment_method IN ('mpesa', 'bank', 'paypal', 'stripe')),
            payout_threshold INTEGER NOT NULL DEFAULT 50,
            email_notifications BOOLEAN DEFAULT TRUE,
            mpesa_phone VARCHAR(20)
        )
    `).then(() => console.log("Payout Settings table ready"))
      .catch(err => console.error("Error creating payout_settings table:", err));

      // Create subscription_tiers table
         pool.query(`
            CREATE TABLE IF NOT EXISTS subscription_tiers (
                id SERIAL PRIMARY KEY,
                creator_id INTEGER NOT NULL REFERENCES creators_page(user_id) ON DELETE CASCADE,
                name VARCHAR(255) NOT NULL,
                price INTEGER NOT NULL CHECK (price >= 0),
                interval VARCHAR(50) NOT NULL CHECK (interval IN ('day', 'month')),
                description TEXT,
                features JSONB,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        `);
        console.log("Subscription tiers table ready");

        // Conversations table
pool.query(`
    CREATE TABLE IF NOT EXISTS conversations (
        id SERIAL PRIMARY KEY,
        user1_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        user2_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        created_at TIMESTAMP DEFAULT NOW(),
        last_message_at TIMESTAMP,
        UNIQUE (user1_id, user2_id)
    )
`).then(() => console.log("Conversations table ready"))
  .catch(err => console.error("Error creating conversations table:", err));

// Messages table
pool.query(`
    CREATE TABLE IF NOT EXISTS messages (
        id SERIAL PRIMARY KEY,
        conversation_id INTEGER REFERENCES conversations(id) ON DELETE CASCADE,
        sender_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        content TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT NOW(),
        read_at TIMESTAMP,
        status VARCHAR(20) DEFAULT 'sent'
    )
`).then(() => console.log("Messages table ready"))
  .catch(err => console.error("Error creating messages table:", err));

// Indexes for performance
pool.query(`
    CREATE INDEX IF NOT EXISTS idx_conversations_user1 ON conversations(user1_id);
    CREATE INDEX IF NOT EXISTS idx_conversations_user2 ON conversations(user2_id);
    CREATE INDEX IF NOT EXISTS idx_conversations_last_message ON conversations(last_message_at);
    CREATE INDEX IF NOT EXISTS idx_messages_conversation ON messages(conversation_id);
    CREATE INDEX IF NOT EXISTS idx_messages_sender ON messages(sender_id);
    CREATE INDEX IF NOT EXISTS idx_messages_created ON messages(created_at);
`).then(() => console.log("Messaging indexes ready"))
  .catch(err => console.error("Error creating messaging indexes:", err));

// Trigger to update last_message_at (using PostgreSQL function)
pool.query(`
    CREATE OR REPLACE FUNCTION update_conversation_timestamp()
    RETURNS TRIGGER AS $$
    BEGIN
        UPDATE conversations
        SET last_message_at = NEW.created_at
        WHERE id = NEW.conversation_id;
        RETURN NEW;
    END;
    $$ LANGUAGE plpgsql;
`)
.then(() => {
    // Drop the trigger first if it exists
    return pool.query(`
        DROP TRIGGER IF EXISTS trg_update_conversation_timestamp ON messages;
    `);
})
.then(() => {
    // Create the trigger again
    return pool.query(`
        CREATE TRIGGER trg_update_conversation_timestamp
        AFTER INSERT ON messages
        FOR EACH ROW EXECUTE FUNCTION update_conversation_timestamp();
    `);
})
.then(() => console.log("Conversation timestamp trigger ready"))
.catch(err => {
    console.error("Error creating trigger/function:", err);
});

// ===== REQ-08 to REQ-17: New columns and tables =====

// Add referral and credit columns to users table
pool.query(`
    ALTER TABLE users
    ADD COLUMN IF NOT EXISTS referred_by INTEGER REFERENCES users(id),
    ADD COLUMN IF NOT EXISTS referral_code VARCHAR(50) UNIQUE,
    ADD COLUMN IF NOT EXISTS credits INTEGER DEFAULT 0,
    ADD COLUMN IF NOT EXISTS free_credits_remaining INTEGER DEFAULT 0,
    ADD COLUMN IF NOT EXISTS free_credits_expiry TIMESTAMP,
    ADD COLUMN IF NOT EXISTS free_credits_used_today INTEGER DEFAULT 0,
    ADD COLUMN IF NOT EXISTS free_credits_last_reset DATE,
    ADD COLUMN IF NOT EXISTS is_active_creator BOOLEAN DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS last_sale_at TIMESTAMP,
    ADD COLUMN IF NOT EXISTS active_until TIMESTAMP,
    ADD COLUMN IF NOT EXISTS onboarding_email_verified BOOLEAN DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS onboarding_profile_photo BOOLEAN DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS onboarding_first_post BOOLEAN DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS badge_level INTEGER DEFAULT 0,
    ADD COLUMN IF NOT EXISTS badge_downgrade_start DATE,
    ADD COLUMN IF NOT EXISTS created_at TIMESTAMP DEFAULT NOW()
`).then(() => console.log("Users table referral/credit columns ready"))
  .catch(err => console.error("Error adding referral/credit columns to users:", err));

// Add boost columns to posts table
pool.query(`
    ALTER TABLE posts
    ADD COLUMN IF NOT EXISTS boost_package VARCHAR(50),
    ADD COLUMN IF NOT EXISTS boost_expires_at TIMESTAMP,
    ADD COLUMN IF NOT EXISTS boost_multiplier INTEGER DEFAULT 1,
    ADD COLUMN IF NOT EXISTS boost_impressions INTEGER DEFAULT 0
`).then(() => console.log("Posts table boost columns ready"))
  .catch(err => console.error("Error adding boost columns to posts:", err));

// Revenue splits table (audit log for REQ-08)
pool.query(`
    CREATE TABLE IF NOT EXISTS revenue_splits (
        id SERIAL PRIMARY KEY,
        subscription_id INTEGER REFERENCES subscriptions(id),
        transaction_id VARCHAR(50),
        total_amount NUMERIC(10,2) NOT NULL,
        creator_id INTEGER REFERENCES users(id),
        creator_amount NUMERIC(10,2) NOT NULL,
        referrer_id INTEGER REFERENCES users(id),
        referrer_amount NUMERIC(10,2) DEFAULT 0,
        platform_amount NUMERIC(10,2) DEFAULT 0,
        referrer_tier VARCHAR(20),
        referrer_active BOOLEAN DEFAULT FALSE,
        active_referral_count INTEGER DEFAULT 0,
        created_at TIMESTAMP DEFAULT NOW()
    )
`).then(() => console.log("Revenue splits table ready"))
  .catch(err => console.error("Error creating revenue_splits table:", err));

// Credit transactions table (REQ-11)
pool.query(`
    CREATE TABLE IF NOT EXISTS credit_transactions (
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        amount INTEGER NOT NULL,
        type VARCHAR(30) NOT NULL,
        description TEXT,
        package_name VARCHAR(50),
        expires_at TIMESTAMP,
        created_at TIMESTAMP DEFAULT NOW()
    )
`).then(() => console.log("Credit transactions table ready"))
  .catch(err => console.error("Error creating credit_transactions table:", err));

// Promotions table (REQ-13)
pool.query(`
    CREATE TABLE IF NOT EXISTS promotions (
        id SERIAL PRIMARY KEY,
        type VARCHAR(50) NOT NULL UNIQUE,
        description TEXT,
        active BOOLEAN DEFAULT FALSE,
        config JSONB DEFAULT '{}',
        created_at TIMESTAMP DEFAULT NOW(),
        updated_at TIMESTAMP DEFAULT NOW()
    )
`).then(() => {
    console.log("Promotions table ready");
    return pool.query(`
        INSERT INTO promotions (type, description, active, config) VALUES
        ('first_week_flash', 'First-week flash sale: 20-30% extra credits on first purchase', false, '{"bonus_percent": 25}'),
        ('weekend_boost', 'Double credits on Saturdays and Sundays', false, '{"multiplier": 2}'),
        ('monthly_recharge', 'Buy 1000+ credits on 1st-5th of month → 15% extra', false, '{"bonus_percent": 15, "min_credits": 1000, "day_start": 1, "day_end": 5}'),
        ('double_credits_week', 'Manual promotion: double credits for a week', false, '{"multiplier": 2}'),
        ('referral_milestone', 'Refer 5 creators → 100 free credits', false, '{"required_referrals": 5, "bonus_credits": 100}'),
        ('performance_bonus', 'Creators earning KSh 20000+/month → bonus credits', false, '{"min_earnings": 20000, "bonus_credits": 200}'),
        ('top_referrer_perk', 'Monthly free credit allowance for top referrers', false, '{"bonus_credits": 500}')
        ON CONFLICT (type) DO NOTHING
    `);
}).then(() => console.log("Default promotions seeded"))
  .catch(err => console.error("Error creating or seeding promotions:", err));

// Dormancy emails log (REQ-15)
pool.query(`
    CREATE TABLE IF NOT EXISTS dormancy_emails (
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        email_type VARCHAR(20) NOT NULL,
        sent_at TIMESTAMP DEFAULT NOW()
    )
`).then(() => console.log("Dormancy emails table ready"))
  .catch(err => console.error("Error creating dormancy_emails table:", err));

// Retention cohorts (REQ-17)
pool.query(`
    CREATE TABLE IF NOT EXISTS retention_cohorts (
        id SERIAL PRIMARY KEY,
        cohort_month DATE NOT NULL,
        total_registered INTEGER DEFAULT 0,
        active_30d INTEGER DEFAULT 0,
        active_60d INTEGER DEFAULT 0,
        active_90d INTEGER DEFAULT 0,
        active_180d INTEGER DEFAULT 0,
        active_365d INTEGER DEFAULT 0,
        calculated_at TIMESTAMP DEFAULT NOW()
    )
`).then(() => console.log("Retention cohorts table ready"))
  .catch(err => console.error("Error creating retention_cohorts table:", err));

// Update transactions type constraint to support new types (incl. co-hosting)
pool.query(`
    ALTER TABLE transactions DROP CONSTRAINT IF EXISTS transactions_type_check
`).then(() => {
    return pool.query(`
        ALTER TABLE transactions ADD CONSTRAINT transactions_type_check
        CHECK (type IN ('subscription', 'payout', 'referral_commission', 'referral_fee', 'platform_fee', 'credit_purchase', 'reactivation_fee', 'badge_reward', 'cohost_payment', 'cohost_refund', 'cohost_host_earning', 'cohost_referrer_earning', 'cohost_platform_fee', 'escrow_deposit', 'escrow_release'))
    `);
}).then(() => console.log("Transactions type constraint updated"))
  .catch(err => console.error("Error updating transactions type constraint:", err));

    // Followers table
    pool.query(`
        CREATE TABLE IF NOT EXISTS followers (
            id SERIAL PRIMARY KEY,
            follower_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            following_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            created_at TIMESTAMP DEFAULT NOW(),
            UNIQUE(follower_id, following_id)
        )
    `).then(() => console.log("Followers table ready"))
      .catch(err => console.error("Error creating followers table:", err));

    pool.query(`
        CREATE INDEX IF NOT EXISTS idx_followers_follower ON followers(follower_id);
        CREATE INDEX IF NOT EXISTS idx_followers_following ON followers(following_id);
    `).then(() => console.log("Followers indexes ready"))
      .catch(err => console.error("Error creating followers indexes:", err));

    // Live Sessions table
    pool.query(`
        CREATE TABLE IF NOT EXISTS live_sessions (
            id VARCHAR(50) PRIMARY KEY,
            creator_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            title VARCHAR(255) NOT NULL,
            description TEXT,
            status VARCHAR(20) DEFAULT 'active',
            started_at TIMESTAMP DEFAULT NOW(),
            ended_at TIMESTAMP,
            viewers INTEGER DEFAULT 0,
            peak_viewers INTEGER DEFAULT 0,
            credits_used INTEGER DEFAULT 0,
            total_donations INTEGER DEFAULT 0
        )
    `).then(() => console.log("Live sessions table ready"))
      .catch(err => console.error("Error creating live_sessions table:", err));

    // Live Donations table
    pool.query(`
        CREATE TABLE IF NOT EXISTS live_donations (
            id SERIAL PRIMARY KEY,
            session_id VARCHAR(50) REFERENCES live_sessions(id) ON DELETE CASCADE,
            donor_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
            amount INTEGER NOT NULL,
            message TEXT,
            created_at TIMESTAMP DEFAULT NOW()
        )
    `).then(() => console.log("Live donations table ready"))
      .catch(err => console.error("Error creating live_donations table:", err));

// ===== CO-HOSTING TABLES =====

// Co-Host Settings table — stores whether a creator has co-hosting enabled and their price
pool.query(`
    CREATE TABLE IF NOT EXISTS cohost_settings (
        creator_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        enabled BOOLEAN DEFAULT TRUE,
        price INTEGER NOT NULL DEFAULT 100 CHECK (price >= 100),
        max_daily_posts INTEGER DEFAULT 5,
        description TEXT,
        updated_at TIMESTAMP DEFAULT NOW()
    )
`).then(() => pool.query(`
    ALTER TABLE cohost_settings DROP CONSTRAINT IF EXISTS cohost_settings_price_check;
    ALTER TABLE cohost_settings ALTER COLUMN enabled SET DEFAULT TRUE;
    ALTER TABLE cohost_settings ALTER COLUMN price SET DEFAULT 100;
    ALTER TABLE cohost_settings ALTER COLUMN max_daily_posts SET DEFAULT 5;
    UPDATE cohost_settings SET max_daily_posts = 5 WHERE max_daily_posts IS DISTINCT FROM 5;
    ALTER TABLE cohost_settings ADD CONSTRAINT cohost_settings_price_check CHECK (price >= 100);
`)).then(() => pool.query(`
    CREATE TABLE IF NOT EXISTS mpp_feature_migrations (
        name VARCHAR(100) PRIMARY KEY,
        applied_at TIMESTAMP NOT NULL DEFAULT NOW()
    )
`)).then(() => pool.query(`
    DO $$
    BEGIN
        IF NOT EXISTS (
            SELECT 1 FROM mpp_feature_migrations
            WHERE name = 'cohosting-enabled-by-default'
        ) THEN
            UPDATE cohost_settings SET enabled = TRUE WHERE enabled IS DISTINCT FROM TRUE;
            INSERT INTO mpp_feature_migrations (name) VALUES ('cohosting-enabled-by-default');
        END IF;
    END $$;
`)).then(() => console.log("Co-host settings and enabled-by-default migration ready"))
  .catch(err => console.error("Error migrating cohost settings:", err));

// Co-Host Requests table — tracks co-post requests from Guest to Host
pool.query(`
    CREATE TABLE IF NOT EXISTS cohost_requests (
        id SERIAL PRIMARY KEY,
        guest_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        host_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        status VARCHAR(20) DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'expired', 'published')),
        price INTEGER NOT NULL,
        payment_method VARCHAR(20),
        payment_status VARCHAR(20) DEFAULT 'pending' CHECK (payment_status IN ('pending', 'held', 'refunding', 'completed', 'refunded', 'failed')),
        mpesa_transaction_id VARCHAR(50),
        mpesa_phone VARCHAR(20),
        payment_reference VARCHAR(100),
        post_title VARCHAR(255),
        post_caption TEXT,
        post_type VARCHAR(50) DEFAULT 'text',
        post_images JSONB DEFAULT '[]',
        post_video_url TEXT,
        post_audio_url TEXT,
        post_tags TEXT[] DEFAULT '{}',
        submitted_at TIMESTAMP DEFAULT NOW(),
        reviewed_at TIMESTAMP,
        expires_at TIMESTAMP DEFAULT (NOW() + INTERVAL '24 hours'),
        created_at TIMESTAMP DEFAULT NOW()
    )
`).then(() => {
    console.log("Co-host requests table ready");
    return pool.query(`
        CREATE INDEX IF NOT EXISTS idx_cohost_requests_host ON cohost_requests(host_id);
        CREATE INDEX IF NOT EXISTS idx_cohost_requests_guest ON cohost_requests(guest_id);
        CREATE INDEX IF NOT EXISTS idx_cohost_requests_status ON cohost_requests(status);
    `);
}).then(() => pool.query(`
    ALTER TABLE cohost_requests
        ADD COLUMN IF NOT EXISTS mpesa_phone VARCHAR(20),
        ADD COLUMN IF NOT EXISTS payment_reference VARCHAR(100);
    ALTER TABLE cohost_requests DROP CONSTRAINT IF EXISTS cohost_requests_status_check;
    ALTER TABLE cohost_requests DROP CONSTRAINT IF EXISTS cohost_requests_payment_status_check;
    ALTER TABLE cohost_requests
        ADD CONSTRAINT cohost_requests_status_check
        CHECK (status IN ('pending', 'pending_approval', 'approved', 'rejected', 'expired', 'published'));
    ALTER TABLE cohost_requests
        ADD CONSTRAINT cohost_requests_payment_status_check
        CHECK (payment_status IN ('pending', 'held', 'refunding', 'completed', 'refunded', 'failed'));
`)).then(() => console.log("Co-host requests indexes and migrations ready"))
  .catch(err => console.error("Error creating cohost_requests table/indexes:", err));

// Notifications table — persistent notification system
pool.query(`
    CREATE TABLE IF NOT EXISTS notifications (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        type VARCHAR(50) NOT NULL,
        title VARCHAR(255),
        message TEXT,
        data JSONB DEFAULT '{}',
        read BOOLEAN DEFAULT FALSE,
        created_at TIMESTAMP DEFAULT NOW()
    )
`).then(() => {
    console.log("Notifications table ready");
    return pool.query(`
        CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id);
        CREATE INDEX IF NOT EXISTS idx_notifications_read ON notifications(user_id, read);
    `);
}).then(() => console.log("Notifications indexes ready"))
  .catch(err => console.error("Error creating notifications table/indexes:", err));

// Add co-post columns to posts table
pool.query(`
    ALTER TABLE posts
    ADD COLUMN IF NOT EXISTS is_copost BOOLEAN DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS cohost_request_id INTEGER,
    ADD COLUMN IF NOT EXISTS cohost_host_id INTEGER
`).then(() => console.log("Posts table co-host columns ready"))
  .catch(err => console.error("Error adding co-host columns to posts:", err));

// Add account_type column to users table (for business accounts)
pool.query(`
    ALTER TABLE users
    ADD COLUMN IF NOT EXISTS account_type VARCHAR(20) DEFAULT 'creator',
    ADD COLUMN IF NOT EXISTS username VARCHAR(30);
    CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower
    ON users (LOWER(username))
    WHERE username IS NOT NULL
`).then(() => console.log("Users account type and username schema ready"))
  .catch(err => console.error("Error migrating users account type/username:", err));

// Admin account access status
pool.query(`
    ALTER TABLE users
    ADD COLUMN IF NOT EXISTS account_status VARCHAR(20) DEFAULT 'active',
    ADD COLUMN IF NOT EXISTS account_status_reason TEXT,
    ADD COLUMN IF NOT EXISTS account_status_updated_at TIMESTAMP,
    ADD COLUMN IF NOT EXISTS account_status_updated_by INTEGER REFERENCES users(id) ON DELETE SET NULL;

    UPDATE users SET account_status = 'active' WHERE account_status IS NULL;

    ALTER TABLE users ALTER COLUMN account_status SET DEFAULT 'active';
    ALTER TABLE users ALTER COLUMN account_status SET NOT NULL;

    DO $$
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'users_account_status_check') THEN
            ALTER TABLE users ADD CONSTRAINT users_account_status_check
            CHECK (account_status IN ('active', 'suspended', 'closed'));
        END IF;
    END
    $$;
`).then(() => console.log("Users table account status columns ready"))
  .catch(err => console.error("Error adding account status columns to users:", err));

pool.query(`
    CREATE INDEX IF NOT EXISTS idx_users_account_status ON users(account_status);
    CREATE INDEX IF NOT EXISTS idx_users_created_at ON users(created_at);
    CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);
`).then(() => console.log("Users admin lookup indexes ready"))
  .catch(err => console.error("Error creating users admin lookup indexes:", err));

// Admin audit log
pool.query(`
    CREATE TABLE IF NOT EXISTS admin_audit_log (
        id BIGSERIAL PRIMARY KEY,
        actor_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
        action VARCHAR(100) NOT NULL,
        target_type VARCHAR(50) NOT NULL,
        target_id INTEGER,
        reason TEXT,
        before_state JSONB,
        after_state JSONB,
        request_id VARCHAR(100),
        created_at TIMESTAMP DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS idx_admin_audit_actor ON admin_audit_log(actor_id);
    CREATE INDEX IF NOT EXISTS idx_admin_audit_target ON admin_audit_log(target_type, target_id);
    CREATE INDEX IF NOT EXISTS idx_admin_audit_created ON admin_audit_log(created_at);
`).then(() => console.log("Admin audit log table ready"))
  .catch(err => console.error("Error creating admin audit log table:", err));

// Business Profiles table
pool.query(`
    CREATE TABLE IF NOT EXISTS business_profiles (
        user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        company_name VARCHAR(255),
        industry VARCHAR(100),
        website VARCHAR(255),
        logo_url TEXT,
        description TEXT,
        verified BOOLEAN DEFAULT FALSE,
        created_at TIMESTAMP DEFAULT NOW()
    )
`).then(() => console.log("Business profiles table ready"))
  .catch(err => console.error("Error creating business_profiles table:", err));

// Campaigns & Escrow tables
pool.query(`
    CREATE TABLE IF NOT EXISTS campaigns (
        id SERIAL PRIMARY KEY,
        business_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        title VARCHAR(255) NOT NULL,
        description TEXT NOT NULL,
        budget INTEGER NOT NULL CHECK (budget > 0),
        deliverables TEXT,
        deadline TIMESTAMP,
        status VARCHAR(20) DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'completed', 'cancelled')),
        escrow_amount INTEGER DEFAULT 0,
        escrow_status VARCHAR(20) DEFAULT 'none' CHECK (escrow_status IN ('none', 'deposited', 'released', 'refunded')),
        payment_method VARCHAR(20),
        mpesa_transaction_id VARCHAR(50),
        selected_proposal_id INTEGER,
        created_at TIMESTAMP DEFAULT NOW()
    )
`).then(() => {
    console.log("Campaigns table ready");
    return pool.query(`
        CREATE TABLE IF NOT EXISTS campaign_proposals (
            id SERIAL PRIMARY KEY,
            campaign_id INTEGER NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
            creator_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            content_sample TEXT,
            pitch TEXT,
            proposed_price INTEGER,
            status VARCHAR(20) DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'rejected', 'delivered', 'completed')),
            credits_spent INTEGER DEFAULT 5,
            submitted_at TIMESTAMP DEFAULT NOW(),
            reviewed_at TIMESTAMP,
            delivered_at TIMESTAMP,
            delivery_notes TEXT,
            post_id INTEGER REFERENCES posts(id) ON DELETE SET NULL,
            UNIQUE(campaign_id, creator_id)
        )
    `);
}).then(() => {
    console.log("Campaign proposals table ready");
    return pool.query(`
        CREATE TABLE IF NOT EXISTS campaign_ratings (
            id SERIAL PRIMARY KEY,
            campaign_id INTEGER NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
            rater_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            rated_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            rating INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5),
            review TEXT,
            created_at TIMESTAMP DEFAULT NOW(),
            UNIQUE(campaign_id, rater_id, rated_id)
        )
    `);
}).then(() => console.log("Campaign ratings table ready"))
  .catch(err => console.error("Error creating campaigns/proposals/ratings tables:", err));

});

// Middleware to verify JWT
const ACCOUNT_STATUS_CACHE_TTL_MS = 30 * 1000;
const accountStatusCache = new Map();

function setCachedAccountStatus(userId, status) {
    if (accountStatusCache.size > 5000) {
        const now = Date.now();
        for (const [key, value] of accountStatusCache) {
            if (value.expiresAt <= now) accountStatusCache.delete(key);
        }
    }
    accountStatusCache.set(String(userId), {
        status,
        expiresAt: Date.now() + ACCOUNT_STATUS_CACHE_TTL_MS
    });
}

async function getAccountStatus(userId) {
    const key = String(userId);
    const cached = accountStatusCache.get(key);
    if (cached && cached.expiresAt > Date.now()) return cached.status;

    const result = await pool.query("SELECT account_status FROM users WHERE id = $1", [userId]);
    const status = result.rowCount === 0 ? "missing" : (result.rows[0].account_status || "active");
    setCachedAccountStatus(userId, status);
    return status;
}

const authenticateToken = async (req, res, next) => {
    const authHeader = req.headers.authorization || req.headers.Authorization;
    const token = authHeader && authHeader.split(" ")[1];

    if (!token) return res.status(401).json({ error: "No token provided" });

    let decoded;
    try {
        decoded = jwt.verify(token, secretKey);
    } catch (error) {
        console.error("Token verification error:", error.message);
        return res.status(401).json({ error: "Invalid token", details: error.message });
    }

    if (!decoded || !decoded.id) {
        return res.status(401).json({ error: "Invalid token" });
    }

    try {
        const accountStatus = await getAccountStatus(decoded.id);
        if (accountStatus === "missing") {
            return res.status(401).json({ error: "Account not found" });
        }
        if (accountStatus !== "active") {
            return res.status(403).json({
                error: "Account access is restricted",
                code: "ACCOUNT_RESTRICTED",
                accountStatus
            });
        }
    } catch (error) {
        if (error.code !== "42703") {
            console.error("Account status check error:", error);
            return res.status(503).json({ error: "Unable to verify account status" });
        }
    }

    req.user = decoded;
    next();
};

const requireAccountType = (...allowedTypes) => async (req, res, next) => {
    try {
        const result = await pool.query(
            "SELECT account_type FROM users WHERE id = $1",
            [req.user.id]
        );
        if (result.rowCount === 0) {
            return res.status(401).json({ error: "Account not found" });
        }
        const accountType = result.rows[0].account_type || "creator";
        if (!allowedTypes.includes(accountType)) {
            return res.status(403).json({
                error: `This action is only available to ${allowedTypes.join(" or ")} accounts`,
                code: "ACCOUNT_TYPE_NOT_ALLOWED"
            });
        }
        req.user.accountType = accountType;
        next();
    } catch (error) {
        console.error("Account type check error:", error);
        res.status(503).json({ error: "Unable to verify account type" });
    }
};

const ALL_ADMIN_PERMISSIONS = Object.freeze([
    "accounts.read",
    "accounts.status",
    "moderation.read",
    "moderation.decide",
    "posts.read",
    "posts.manage",
    "finance.read",
    "finance.export",
    "finance.action",
    "staff.manage"
]);

const ROLE_PERMISSIONS = Object.freeze({
    admin: ALL_ADMIN_PERMISSIONS,
    moderator: Object.freeze(["moderation.read", "moderation.decide"])
});

function permissionsForRole(role) {
    return ROLE_PERMISSIONS[role] || [];
}

const requireAnyPermission = (requiredPermissions) => async (req, res, next) => {
    try {
        const result = await pool.query(
            "SELECT id, name, email, role FROM users WHERE id = $1",
            [req.user.id]
        );
        if (result.rowCount === 0) {
            return res.status(401).json({ error: "Account not found" });
        }

        const staff = result.rows[0];
        const permissions = permissionsForRole(staff.role);
        const allowed = Array.isArray(requiredPermissions) ? requiredPermissions : [requiredPermissions];
        if (!allowed.some((permission) => permissions.includes(permission))) {
            return res.status(403).json({
                error: "You do not have permission to perform this action",
                code: "PERMISSION_DENIED",
                permission: allowed[0]
            });
        }

        req.staff = {
            id: staff.id,
            name: staff.name,
            email: staff.email,
            role: staff.role,
            permissions
        };
        next();
    } catch (error) {
        console.error("Permission check error:", error);
        res.status(503).json({ error: "Unable to verify permissions" });
    }
};

const requirePermission = (permission) => requireAnyPermission([permission]);

// Verify Moderator
app.get("/verify-moderator", authenticateToken, async (req, res) => {
    try {
        const result = await pool.query(
            "SELECT id, role FROM users WHERE id = $1 AND role IN ('moderator', 'admin')",
            [req.user.id]
        );
        if (result.rowCount === 0) {
            return res.status(403).json({ error: "Unauthorized: Moderator access required" });
        }
        res.json({ user: result.rows[0] });
    } catch (error) {
        console.error("Verify moderator error:", error);
        res.status(500).json({ error: "Server error", details: error.message });
    }
});

const MODERATION_CONTENT_TYPES = Object.freeze(["image", "video", "audio", "article", "gallery", "text"]);
const MODERATION_REPORT_REASONS = Object.freeze([
    "inappropriate",
    "misleading",
    "copyright",
    "spam",
    "harassment",
    "hate_speech",
    "privacy",
    "other"
]);

// Fetch Moderation Posts
app.get("/moderation/posts", authenticateToken, requirePermission("moderation.read"), async (req, res) => {
    const status = typeof req.query.status === "string" ? req.query.status : "all";
    const type = typeof req.query.type === "string" ? req.query.type : "all";
    const reason = typeof req.query.reason === "string" ? req.query.reason : "all";
    const search = typeof req.query.search === "string" ? req.query.search.trim().slice(0, 120) : "";
    const sort = typeof req.query.sort === "string" ? req.query.sort : "reports";
    const createdFrom = typeof req.query.created_from === "string" ? req.query.created_from : "";
    const createdTo = typeof req.query.created_to === "string" ? req.query.created_to : "";
    const limit = parseBoundedInt(req.query.limit, 20, 1, 100);
    const offset = parseBoundedInt(req.query.offset, 0, 0, 1000000);

    if (!["all", "pending", "approved", "flagged", "restricted"].includes(status)) {
        return res.status(400).json({ error: "Invalid status filter" });
    }
    if (type !== "all" && !MODERATION_CONTENT_TYPES.includes(type)) {
        return res.status(400).json({ error: "Invalid content type filter" });
    }
    if (reason !== "all" && !MODERATION_REPORT_REASONS.includes(reason)) {
        return res.status(400).json({ error: "Invalid report reason filter" });
    }
    if (!["reports", "newest", "views", "risk"].includes(sort)) {
        return res.status(400).json({ error: "Invalid sort option" });
    }
    if (createdFrom && !isValidDateOnly(createdFrom)) {
        return res.status(400).json({ error: "Invalid created_from date" });
    }
    if (createdTo && !isValidDateOnly(createdTo)) {
        return res.status(400).json({ error: "Invalid created_to date" });
    }
    if (createdFrom && createdTo && createdFrom > createdTo) {
        return res.status(400).json({ error: "created_from must be before created_to" });
    }
    if (limit === null) {
        return res.status(400).json({ error: "Limit must be between 1 and 100" });
    }
    if (offset === null) {
        return res.status(400).json({ error: "Offset is invalid" });
    }

    try {
        const exactPostLookup = /^\d+$/.test(search);
        const baseConditions = exactPostLookup ? [] : ["p.is_draft = FALSE", "p.expires_at > NOW()"];
        const params = [];
        const conditions = [...baseConditions];
        const countsParams = [];
        const countsConditions = [...baseConditions];

        if (status !== "all") {
            params.push(status);
            conditions.push(`p.status = $${params.length}`);
        }
        if (type !== "all") {
            params.push(type);
            conditions.push(`p.type = $${params.length}`);
            countsParams.push(type);
            countsConditions.push(`p.type = $${countsParams.length}`);
        }
        if (reason !== "all") {
            params.push(reason);
            conditions.push(`EXISTS (
                SELECT 1 FROM reports rr
                WHERE rr.post_id = p.id AND rr.reason::text = $${params.length}
            )`);
            countsParams.push(reason);
            countsConditions.push(`EXISTS (
                SELECT 1 FROM reports cr
                WHERE cr.post_id = p.id AND cr.reason::text = $${countsParams.length}
            )`);
        }
        if (search) {
            const pattern = `%${escapeLikeValue(search)}%`;
            params.push(search, pattern);
            conditions.push(`(p.id::text = $${params.length - 1} OR p.title ILIKE $${params.length} OR u.name ILIKE $${params.length} OR u.username ILIKE $${params.length})`);
            countsParams.push(search, pattern);
            countsConditions.push(`(p.id::text = $${countsParams.length - 1} OR p.title ILIKE $${countsParams.length} OR u.name ILIKE $${countsParams.length} OR u.username ILIKE $${countsParams.length})`);
        }
        if (createdFrom) {
            params.push(createdFrom);
            conditions.push(`p.created_at >= $${params.length}::date`);
            countsParams.push(createdFrom);
            countsConditions.push(`p.created_at >= $${countsParams.length}::date`);
        }
        if (createdTo) {
            params.push(createdTo);
            conditions.push(`p.created_at < ($${params.length}::date + INTERVAL '1 day')`);
            countsParams.push(createdTo);
            countsConditions.push(`p.created_at < ($${countsParams.length}::date + INTERVAL '1 day')`);
        }

        const whereClause = `WHERE ${conditions.join(" AND ")}`;
        const countsWhereClause = `WHERE ${countsConditions.join(" AND ")}`;
        const orderBy = {
            reports: "report_count DESC, p.created_at DESC, p.id DESC",
            newest: "p.created_at DESC, p.id DESC",
            views: "p.views DESC, p.created_at DESC, p.id DESC",
            risk: "(COUNT(DISTINCT r.id) * 10 + CASE WHEN COALESCE(bool_or(r.reason IN ('harassment', 'hate_speech')), FALSE) THEN 30 ELSE 0 END) DESC, p.created_at DESC, p.id DESC"
        }[sort];

        const result = await pool.query(
            `SELECT
                p.id, p.user_id AS creator_id, p.type, p.title, p.caption,
                array_to_json(p.tags) AS tags, p.images, p.video_url, p.audio_url,
                p.created_at, p.status, p.views, p.duration, p.read_time,
                u.name AS creator_name, u.username AS creator_username, cp.profile_image AS creator_avatar,
                u.badge_level AS creator_badge_level,
                COUNT(DISTINCT l.id)::int AS likes,
                COUNT(DISTINCT c.id)::int AS comments,
                COUNT(DISTINCT r.id)::int AS report_count,
                COALESCE(array_remove(array_agg(DISTINCT r.reason::text), NULL::text), ARRAY[]::text[]) AS report_reasons,
                (SELECT rr.message FROM reports rr
                 WHERE rr.post_id = p.id
                 ORDER BY rr.timestamp DESC NULLS LAST, rr.id DESC LIMIT 1) AS latest_report_message,
                (SELECT rr.timestamp FROM reports rr
                 WHERE rr.post_id = p.id
                 ORDER BY rr.timestamp DESC NULLS LAST, rr.id DESC LIMIT 1) AS latest_report_at
             FROM posts p
             LEFT JOIN users u ON p.user_id = u.id
             LEFT JOIN creators_page cp ON p.user_id = cp.user_id
             LEFT JOIN likes l ON p.id = l.post_id
             LEFT JOIN comments c ON p.id = c.post_id
             LEFT JOIN reports r ON p.id = r.post_id
             ${whereClause}
             GROUP BY p.id, p.user_id, p.type, p.title, p.caption, p.images, p.video_url, p.audio_url,
                      p.created_at, p.status, p.views, p.duration, p.read_time,
                      u.name, cp.profile_image, u.badge_level
             ORDER BY ${orderBy}
             LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
            [...params, limit, offset]
        );

        const posts = result.rows.map((post) => {
            const reportReasons = Array.isArray(post.report_reasons)
                ? post.report_reasons.filter(Boolean)
                : [];
            const reportCount = post.report_count || 0;
            const riskScore = Math.min(
                reportCount * 10 + (reportReasons.includes("harassment") || reportReasons.includes("hate_speech") ? 30 : 0),
                100
            );

            return {
                id: post.id,
                creatorId: post.creator_id,
                type: post.type,
                title: post.title,
                caption: post.caption,
                tags: Array.isArray(post.tags) ? post.tags : [],
                images: Array.isArray(post.images) ? post.images : [],
                video_url: post.video_url,
                audio_url: post.audio_url,
                created_at: post.created_at,
                status: post.status,
                creatorName: post.creator_name,
                creatorAvatar: post.creator_avatar || null,
                creatorBadgeLevel: post.creator_badge_level || 0,
                likes: post.likes || 0,
                comments: post.comments || 0,
                views: post.views || 0,
                reportCount,
                reportReasons,
                latestReportMessage: post.latest_report_message || "",
                latestReportAt: post.latest_report_at || null,
                duration: post.duration,
                read_time: post.read_time,
                creatorScore: Math.max(100 - reportCount * 5, 0),
                riskScore,
                contentFlags: reportReasons.includes("hate_speech") ? ["potentially-controversial"] : []
            };
        });

        const totalResult = await pool.query(
            `SELECT COUNT(*)::int AS total
             FROM posts p
             LEFT JOIN users u ON p.user_id = u.id
             ${whereClause}`,
            params
        );
        const total = totalResult.rows[0].total;

        const countsResult = await pool.query(
            `SELECT p.status, COUNT(*)::int AS count
             FROM posts p
             LEFT JOIN users u ON p.user_id = u.id
             ${countsWhereClause}
             GROUP BY p.status`,
            countsParams
        );
        const statusCounts = { pending: 0, approved: 0, flagged: 0, restricted: 0 };
        countsResult.rows.forEach((row) => {
            if (Object.prototype.hasOwnProperty.call(statusCounts, row.status)) {
                statusCounts[row.status] = row.count;
            }
        });

        res.json({
            posts,
            statusCounts,
            pagination: {
                limit,
                offset,
                total,
                page: Math.floor(offset / limit) + 1,
                pages: total === 0 ? 0 : Math.ceil(total / limit)
            }
        });
    } catch (error) {
        console.error("Moderation posts fetch error:", error);
        res.status(500).json({ error: "Failed to fetch moderation posts" });
    }
});

// Fetch Reports for a Post
app.get("/posts/:postId/reports", authenticateToken, requirePermission("moderation.read"), async (req, res) => {
    const postIdText = String(req.params.postId);
    if (!/^\d+$/.test(postIdText)) {
        return res.status(400).json({ error: "Invalid post ID" });
    }
    const postId = Number.parseInt(postIdText, 10);
    if (!Number.isInteger(postId) || postId <= 0) {
        return res.status(400).json({ error: "Invalid post ID" });
    }

    try {
        const result = await pool.query(
            `SELECT id AS report_id, post_id, reason, message, timestamp, status
             FROM reports
             WHERE post_id = $1
             ORDER BY timestamp DESC`,
            [postId]
        );

        res.json(result.rows.map(report => ({
            reportId: report.report_id,
            postId: report.post_id,
            reason: report.reason,
            message: report.message || "",
            timestamp: report.timestamp,
            status: report.status
        })));
    } catch (error) {
        console.error("Post reports fetch error:", error);
        res.status(500).json({ error: "Failed to fetch reports", details: error.message });
    }
});

// Update Post Status
app.patch("/posts/:postId/status", authenticateToken, requirePermission("moderation.decide"), async (req, res) => {
    const postIdText = String(req.params.postId);
    if (!/^\d+$/.test(postIdText)) {
        return res.status(400).json({ error: "Invalid post ID" });
    }
    const postId = Number.parseInt(postIdText, 10);
    if (!Number.isInteger(postId) || postId <= 0) {
        return res.status(400).json({ error: "Invalid post ID" });
    }

    const status = typeof req.body?.status === "string" ? req.body.status.trim() : "";
    const reason = typeof req.body?.reason === "string" ? req.body.reason.trim() : "";
    const comment = typeof req.body?.comment === "string" ? req.body.comment.trim() : "";
    const validStatuses = ["pending", "approved", "flagged", "restricted"];

    if (!validStatuses.includes(status)) {
        return res.status(400).json({ error: "Invalid status. Must be one of: " + validStatuses.join(", ") });
    }
    if (status === "flagged" && !reason) {
        return res.status(400).json({ error: "Reason is required for flagging" });
    }
    if (reason.length > 50) {
        return res.status(400).json({ error: "Reason must be 50 characters or fewer" });
    }
    if (comment.length > 2000) {
        return res.status(400).json({ error: "Comment must be 2000 characters or fewer" });
    }

    let client;
    try {
        client = await pool.connect();
        await client.query("BEGIN");

        const postResult = await client.query(
            `SELECT id, user_id, status
             FROM posts
             WHERE id = $1
             FOR UPDATE`,
            [postId]
        );
        if (postResult.rowCount === 0) {
            await client.query("ROLLBACK");
            return res.status(404).json({ error: "Post not found" });
        }

        const current = postResult.rows[0];
        const beforeState = { status: current.status };

        if (current.status !== status) {
            await client.query(
                "UPDATE posts SET status = $1 WHERE id = $2",
                [status, postId]
            );
        }

        let resolvedReports = 0;
        if (status === "approved" || status === "restricted") {
            const resolved = await client.query(
                "UPDATE reports SET status = 'resolved' WHERE post_id = $1 AND status <> 'resolved'",
                [postId]
            );
            resolvedReports = resolved.rowCount;
        }

        if (comment) {
            await client.query(
                `INSERT INTO moderation_comments (post_id, moderator_id, comment)
                 VALUES ($1, $2, $3)`,
                [postId, req.staff.id, comment]
            );
        }

        let flaggedReportId = null;
        if (status === "flagged" && reason) {
            const flagged = await client.query(
                `INSERT INTO reports (post_id, creator_id, reporter_id, reason, message, timestamp, status)
                 VALUES ($1, $2, $3, $4, $5, NOW(), 'pending')
                 ON CONFLICT (post_id, reporter_id) DO UPDATE
                 SET reason = EXCLUDED.reason,
                     message = EXCLUDED.message,
                     timestamp = NOW(),
                     status = 'pending'
                 RETURNING id`,
                [postId, current.user_id, req.staff.id, reason, comment || "Moderator flagged"]
            );
            flaggedReportId = flagged.rows[0].id;
        }

        const requestId = getRequestId(req);
        const afterState = {
            status,
            resolvedReports,
            flaggedReportId
        };

        await client.query(
            `INSERT INTO admin_audit_log
                (actor_id, action, target_type, target_id, reason, before_state, after_state, request_id)
             VALUES ($1, 'moderation.post.status', 'post', $2, $3, $4::jsonb, $5::jsonb, $6)`,
            [
                req.staff.id,
                postId,
                reason || comment || null,
                JSON.stringify(beforeState),
                JSON.stringify(afterState),
                requestId
            ]
        );

        await client.query("COMMIT");

        res.json({
            message: `Post ${status} successfully`,
            postId,
            status,
            previousStatus: current.status,
            resolvedReports,
            audit: { requestId }
        });
    } catch (error) {
        if (client) {
            try {
                await client.query("ROLLBACK");
            } catch (rollbackError) {
                console.error("Moderation rollback error:", rollbackError.message);
            }
        }
        console.error("Update post status error:", error);
        res.status(500).json({ error: "Failed to update post status" });
    } finally {
        if (client) client.release();
    }
});

app.get("/api/admin/posts/:postId/audit", authenticateToken, requirePermission("moderation.read"), async (req, res) => {
    const postIdText = String(req.params.postId);
    if (!/^\d+$/.test(postIdText)) {
        return res.status(400).json({ error: "Invalid post ID" });
    }
    const postId = Number.parseInt(postIdText, 10);
    if (!Number.isInteger(postId) || postId <= 0) {
        return res.status(400).json({ error: "Invalid post ID" });
    }

    const limit = parseBoundedInt(req.query.limit, 20, 1, 100);
    const offset = parseBoundedInt(req.query.offset, 0, 0, 1000000);
    if (limit === null) {
        return res.status(400).json({ error: "Limit must be between 1 and 100" });
    }
    if (offset === null) {
        return res.status(400).json({ error: "Offset is invalid" });
    }

    try {
        const exists = await pool.query("SELECT 1 FROM posts WHERE id = $1", [postId]);
        if (exists.rowCount === 0) {
            return res.status(404).json({ error: "Post not found" });
        }

        const countResult = await pool.query(
            `SELECT COUNT(*)::int AS total
             FROM admin_audit_log
             WHERE target_type = 'post' AND target_id = $1`,
            [postId]
        );
        const total = countResult.rows[0].total;

        const result = await pool.query(
            `SELECT
                a.id, a.action, a.reason, a.before_state, a.after_state, a.request_id, a.created_at,
                a.actor_id, u.name AS actor_name, u.email AS actor_email
             FROM admin_audit_log a
             LEFT JOIN users u ON u.id = a.actor_id
             WHERE a.target_type = 'post' AND a.target_id = $1
             ORDER BY a.created_at DESC, a.id DESC
             LIMIT $2 OFFSET $3`,
            [postId, limit, offset]
        );

        res.json({
            items: result.rows.map((row) => ({
                id: row.id,
                action: row.action,
                reason: row.reason,
                beforeState: row.before_state,
                afterState: row.after_state,
                requestId: row.request_id,
                createdAt: row.created_at,
                actor: row.actor_name
                    ? { id: row.actor_id, name: row.actor_name, email: row.actor_email }
                    : null
            })),
            pagination: {
                limit,
                offset,
                total,
                page: Math.floor(offset / limit) + 1,
                pages: total === 0 ? 0 : Math.ceil(total / limit)
            }
        });
    } catch (error) {
        console.error("Admin post audit error:", error);
        res.status(500).json({ error: "Failed to load post decision history" });
    }
});

// Get M-Pesa OAuth Token
async function getAccessToken() {
    try {
        console.log("M-Pesa Environment:", process.env.MPESA_ENV);
        const response = await axios.get(
            process.env.MPESA_ENV === 'production'
                ? 'https://api.safaricom.co.ke/oauth/v1/generate?grant_type=client_credentials'
                : 'https://sandbox.safaricom.co.ke/oauth/v1/generate?grant_type=client_credentials',
            {
                auth: {
                    username: process.env.MPESA_CONSUMER_KEY,
                    password: process.env.MPESA_CONSUMER_SECRET
                }
            }
        );
        return response.data.access_token;
    } catch (error) {
        console.error("Access Token Error:", error.response?.data || error.message);
        throw new Error('Failed to generate M-Pesa access token: ' + error.message);
    }
}

// M-Pesa STK Push Endpoint
app.post("/api/mpesa/stkpush", authenticateToken, async (req, res) => {
    const { subscriptionId, amount, phoneNumber } = req.body;

    try {
        console.log("➡️ Received STK Push request:", { subscriptionId, amount, phoneNumber });

        // Validate and verify pending subscription
        if (!subscriptionId || isNaN(subscriptionId)) {
            return res.status(400).json({ error: "Invalid subscription ID" });
        }
        if (!amount || isNaN(amount) || amount <= 0) {
            return res.status(400).json({ error: "Invalid amount" });
        }
        if (!phoneNumber || !/^254\d{9}$/.test(phoneNumber)) {
            return res.status(400).json({ error: "Invalid phone number. Must be in 254XXXXXXXXX format" });
        }

        // Verify pending subscription
        const subResult = await pool.query(
            "SELECT id, payment_status FROM subscriptions WHERE id = $1 AND user_id = $2 AND payment_status = 'pending'",
            [subscriptionId, req.user.id]
        );
        if (subResult.rowCount === 0) {
            console.log("❌ No pending subscription found.");
            return res.status(404).json({ error: "Pending subscription not found" });
        }

        console.log("✅ Subscription confirmed. Fetching access token...");

        const token = await getAccessToken();
        console.log("🔐 Access token acquired");

        const timestamp = new Date().toISOString().replace(/[^0-9]/g, '').slice(0, -3);
        console.log("🕒 Timestamp:", timestamp);

        const password = Buffer.from(`${process.env.PAYBILL_NUMBER}${process.env.PASSKEY}${timestamp}`).toString('base64');

        console.log("📞 Initiating STK Push to Safaricom API");

        const response = await axios.post(
            process.env.MPESA_ENV === 'production'
                ? 'https://api.safaricom.co.ke/mpesa/stkpush/v1/processrequest'
                : 'https://sandbox.safaricom.co.ke/mpesa/stkpush/v1/processrequest',
            {
                BusinessShortCode: process.env.PAYBILL_NUMBER,
                Password: password,
                Timestamp: timestamp,
                TransactionType: 'CustomerPayBillOnline',
                Amount: amount,
                PartyA: phoneNumber,
                PartyB: process.env.PAYBILL_NUMBER,
                PhoneNumber: phoneNumber,
                CallBackURL: process.env.MPESA_CALLBACK_URL,
                AccountReference: `MPP_Sub_${subscriptionId}`,
                TransactionDesc: 'My Paid Posts Subscription'
            },
            { headers: { Authorization: `Bearer ${token}` } }
        );

        console.log("✅ STK Push initiated:", response.data.CheckoutRequestID);

        // Save the CheckoutRequestID in mpesa_transaction_id
        await pool.query(
            "UPDATE subscriptions SET mpesa_transaction_id = $1 WHERE id = $2",
            [response.data.CheckoutRequestID, subscriptionId]
        );

        res.json({ success: true, data: response.data });
    } catch (error) {
        console.error("❌ STK Push error:", error.response?.data || error.message);
        res.status(500).json({ error: "Payment initiation failed: " + (error.response?.data?.error || error.message) });
    }
});

// Update /api/mpesa/callback to insert into transactions
app.post("/api/mpesa/callback", async (req, res) => {
    try {
        console.log("📥 Full Callback Payload:", JSON.stringify(req.body, null, 2));

        const stkCallback = req.body.Body?.stkCallback;
        if (!stkCallback || typeof stkCallback.ResultCode === 'undefined') {
            console.error("❌ Invalid callback structure received:", JSON.stringify(req.body, null, 2));
            return res.status(400).json({ error: "Invalid callback data" });
        }

        const { ResultCode, ResultDesc, CallbackMetadata, CheckoutRequestID } = stkCallback;
        console.log("ℹ️ Extracted fields =>", { ResultCode, ResultDesc, CheckoutRequestID });

        const transactionId = CallbackMetadata?.Item.find(item => item.Name === 'MpesaReceiptNumber')?.Value || null;
        console.log("💳 Mpesa Receipt Number:", transactionId || "N/A");

        // Find the subscription using the CheckoutRequestID
        const subResult = await pool.query(
            "SELECT id, creator_id, amount FROM subscriptions WHERE mpesa_transaction_id = $1",
            [CheckoutRequestID]
        );

        if (subResult.rowCount === 0) {
            console.log("ℹ️ No matching subscription found; checking for credit purchase transaction...");
            const creditResult = await pool.query(
                `SELECT id, creator_id, description FROM transactions WHERE transaction_id = $1 AND type = 'credit_purchase' AND status = 'pending'`,
                [CheckoutRequestID]
            );

            if (creditResult.rowCount > 0) {
                const purchase = creditResult.rows[0];
                await processCreditPurchaseCallback(purchase, ResultCode, transactionId, CheckoutRequestID);
                return res.sendStatus(200);
            }

            // Check for pending campaign escrow deposit
            const campaignRes = await pool.query(
                `SELECT id, business_id, title, budget FROM campaigns WHERE mpesa_transaction_id = $1`,
                [CheckoutRequestID]
            );
            if (campaignRes.rowCount > 0) {
                const campaign = campaignRes.rows[0];
                if (ResultCode === 0) {
                    await pool.query(
                        `UPDATE campaigns SET status = 'open', escrow_status = 'deposited', mpesa_receipt_number = $1 WHERE id = $2`,
                        [transactionId || CheckoutRequestID, campaign.id]
                    );
                    await pool.query(
                        `INSERT INTO transactions (creator_id, type, amount, status, transaction_id, description)
                         VALUES ($1, 'escrow_deposit', $2, 'completed', $3, $4)`,
                        [campaign.business_id, -campaign.budget, transactionId || CheckoutRequestID, `Escrow deposit for campaign #${campaign.id}: ${campaign.title}`]
                    );
                    console.log(`✅ Escrow deposit confirmed for campaign #${campaign.id}`);
                } else {
                    await pool.query(
                        `UPDATE campaigns SET status = 'cancelled', escrow_status = 'deposit_failed' WHERE id = $1`,
                        [campaign.id]
                    );
                    console.log(`❌ Escrow deposit failed for campaign #${campaign.id}`);
                }
                return res.sendStatus(200);
            }

            console.error("❌ No matching subscription, credit purchase, or campaign escrow found for CheckoutRequestID:", CheckoutRequestID);
            return res.status(404).json({ error: "Transaction not found for this CheckoutRequestID" });
        }

        const subscriptionId = subResult.rows[0].id;
        const creatorId = subResult.rows[0].creator_id;
        const amount = subResult.rows[0].amount;

        const status = ResultCode === 0 ? 'completed' : 'failed';
        console.log(`✅ Payment ${status.toUpperCase()} for subscription ID: ${subscriptionId}`);

        // Start transaction
        await pool.query("BEGIN");

        // Update subscriptions
        await pool.query(
            "UPDATE subscriptions SET payment_status = $1, mpesa_transaction_id = $2 WHERE id = $3",
            [status, transactionId || CheckoutRequestID, subscriptionId]
        );

        // Insert creator transaction with gross subscription amount
        await pool.query(
            `INSERT INTO transactions (creator_id, type, amount, status, transaction_id, description, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, NOW())`,
            [
                creatorId,
                'subscription',
                amount,
                status,
                transactionId || CheckoutRequestID,
                `Subscription payment for ID ${subscriptionId}`
            ]
        );

        if (status === 'completed') {
            await processRevenueSplit(subscriptionId, creatorId, amount, transactionId || CheckoutRequestID);
        }

        await pool.query("COMMIT");

        res.sendStatus(200);
    } catch (error) {
        await pool.query("ROLLBACK");
        console.error("❌ Callback processing error:", error.stack || error.message);
        res.status(500).json({ error: "Failed to process callback" });
    }
});


// Subscription Status Endpoint
app.get("/api/subscription/status/:subscriptionId", authenticateToken, async (req, res) => {
    const { subscriptionId } = req.params;
    try {
        const result = await pool.query(
            "SELECT payment_status, plan, amount, end_date FROM subscriptions WHERE id = $1 AND user_id = $2",
            [subscriptionId, req.user.id]
        );
        if (result.rowCount === 0) {
            return res.status(404).json({ error: "Subscription not found" });
        }
        res.json({ status: result.rows[0].payment_status, subscription: result.rows[0] });
    } catch (error) {
        console.error("Subscription status error:", error);
        res.status(500).json({ error: "Failed to fetch subscription status" });
    }
});

// Subscribe Endpoint
app.post("/subscribe", authenticateToken, async (req, res) => {
    const { creator_id, tier_id, plan, duration_days, amount, payment_method, payment_details } = req.body;
    const userId = req.user.id;

    try {
        // Validate inputs
        if (!creator_id || isNaN(creator_id)) {
            return res.status(400).json({ error: "Invalid creator ID" });
        }
        if (!tier_id || isNaN(tier_id)) {
            return res.status(400).json({ error: "Invalid tier ID" });
        }
        if (!plan) {
            return res.status(400).json({ error: "Plan is required" });
        }
        if (!duration_days || isNaN(duration_days) || duration_days < 1 || duration_days > 365) {
            return res.status(400).json({ error: "Invalid duration, must be between 1 and 365 days" });
        }
        if (!amount || isNaN(amount) || amount <= 0) {
            return res.status(400).json({ error: "Invalid amount" });
        }
        if (!['mpesa', 'card'].includes(payment_method)) {
            return res.status(400).json({ error: "Invalid payment method. Must be 'mpesa' or 'card'" });
        }
        if (!payment_details || typeof payment_details !== 'object') {
            return res.status(400).json({ error: "Payment details are required" });
        }
        if (payment_method === 'mpesa') {
            if (!payment_details.phone || !/^254\d{9}$/.test(payment_details.phone)) {
                return res.status(400).json({ error: "Invalid M-Pesa phone number" });
            }
        } else {
            return res.status(400).json({ error: "Card payments are not yet supported" });
        }
        if (parseInt(creator_id) === userId) {
            return res.status(400).json({ error: "Cannot subscribe to yourself" });
        }

        // Verify creator exists
        const creatorResult = await pool.query(
            `SELECT u.id FROM users u JOIN creators_page cp ON u.id = cp.user_id WHERE u.id = $1`,
            [creator_id]
        );
        if (creatorResult.rowCount === 0) {
            return res.status(404).json({ error: "Creator not found or not a creator account" });
        }

        // Validate tier
        const tierResult = await pool.query(
            `SELECT id, name, price, interval FROM subscription_tiers 
             WHERE id = $1 AND creator_id = $2 AND interval IN ('month', 'day')`,
            [tier_id, creator_id]
        );
        if (tierResult.rowCount === 0) {
            return res.status(404).json({ error: "Subscription tier not found, not owned by creator, or not Monthly/Daily" });
        }

        const tier = tierResult.rows[0];

        // Validate duration and amount
        let validatedDuration = duration_days;
        let validatedAmount = amount;
        if (tier.interval === 'month') {
            if (duration_days !== 30) {
                return res.status(400).json({ error: "Monthly plans must have a duration of 30 days" });
            }
            if (amount !== tier.price) {
                return res.status(400).json({ error: `Amount must be ${tier.price} for monthly plan` });
            }
        } else if (tier.interval === 'day') {
            if (amount !== tier.price * duration_days) {
                return res.status(400).json({ error: `Amount must be ${tier.price} * ${duration_days} = ${tier.price * duration_days} for daily plan` });
            }
        }

        // Check for existing active subscription
        const existingSub = await pool.query(
            `SELECT id FROM subscriptions WHERE user_id = $1 AND creator_id = $2 AND end_date > CURRENT_DATE AND payment_status = 'completed'`,
            [userId, creator_id]
        );
        if (existingSub.rowCount > 0) {
            return res.status(400).json({ error: "You already have an active subscription to this creator" });
        }

        // Check for pending or failed subscription
        const pendingOrFailedSub = await pool.query(
            `SELECT id FROM subscriptions WHERE user_id = $1 AND creator_id = $2 AND payment_status IN ('pending', 'failed')`,
            [userId, creator_id]
        );

        // Calculate dates
        const startDate = new Date().toISOString().split('T')[0];
        const endDate = new Date();
        endDate.setUTCDate(endDate.getUTCDate() + validatedDuration);
        const endDateStr = endDate.toISOString().split('T')[0];

        let result;
        if (pendingOrFailedSub.rowCount > 0) {
            // Update existing pending/failed subscription
            result = await pool.query(
                `UPDATE subscriptions 
                 SET plan = $1, start_date = $2, end_date = $3, amount = $4, payment_method = $5, payment_status = $6, mpesa_transaction_id = NULL
                 WHERE id = $7
                 RETURNING id, user_id, creator_id, plan, start_date, end_date, amount, payment_method, payment_status`,
                [
                    tier.name,
                    startDate,
                    endDateStr,
                    validatedAmount,
                    payment_method,
                    'pending',
                    pendingOrFailedSub.rows[0].id
                ]
            );
        } else {
            // Insert new subscription
            result = await pool.query(
                `INSERT INTO subscriptions (user_id, creator_id, plan, start_date, end_date, amount, payment_method, payment_status)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                 RETURNING id, user_id, creator_id, plan, start_date, end_date, amount, payment_method, payment_status`,
                [
                    userId,
                    creator_id,
                    tier.name,
                    startDate,
                    endDateStr,
                    validatedAmount,
                    payment_method,
                    'pending'
                ]
            );
        }

        // Trigger STK Push for M-Pesa
        if (payment_method === 'mpesa') {
            const subscriptionId = result.rows[0].id;
            const phoneNumber = payment_details.phone;

            const stkResponse = await axios.post(
                `${apiBaseUrl}/api/mpesa/stkpush`,
                { subscriptionId, amount: validatedAmount, phoneNumber },
                { headers: { Authorization: `Bearer ${req.headers.authorization.split(' ')[1]}` } }
            );

            if (!stkResponse.data.success) {
                console.error("STK Push Response:", stkResponse.data);
                await pool.query("DELETE FROM subscriptions WHERE id = $1", [subscriptionId]);
                return res.status(500).json({ error: "Failed to initiate M-Pesa payment", details: stkResponse.data.error });
            }
        }

        res.status(201).json({
            message: "Subscription created or updated, payment initiated",
            subscription: result.rows[0]
        });
    } catch (error) {
        console.error("Subscribe error:", error);
        if (error.code === "23505") {
            return res.status(400).json({ error: "Subscription already exists" });
        }
        res.status(500).json({
            error: "Failed to create or update subscription",
            details: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
});

// Signup
app.post("/signup", async (req, res) => {
    const { name, email, password, moderatorId, moderator, role, referralCode, accountType, companyName, industry } = req.body;
    let client;
    let transactionStarted = false;

    try {
        if (!name || !email || !password) {
            return res.status(400).json({ error: "Name, email, and password are required" });
        }

        // Check if email already exists
        const existingUser = await pool.query("SELECT id FROM users WHERE email = $1", [email]);
        if (existingUser.rowCount > 0) {
            return res.status(400).json({ error: "Email already exists" });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        // Moderator logic (unchanged — preserved)
        let finalModeratorId = moderatorId || 'Md-1';
        if (moderatorId) {
            const moderatorResult = await pool.query(
                "SELECT id, name FROM users WHERE user_moderation_id = $1",
                [moderatorId]
            );
            if (moderatorResult.rowCount === 0) {
                return res.status(400).json({ error: "Invalid moderator ID" });
            }
            if (moderator && moderator !== moderatorResult.rows[0].name) {
                return res.status(400).json({ error: "Moderator name does not match ID" });
            }
        }

        const validRoles = ["user", "moderator", "admin"];
        const finalRole = validRoles.includes(role) ? role : "user";
        const finalAccountType = accountType === 'business' ? 'business' : 'creator';
        const requestedUsername = typeof req.body.username === "string"
            ? req.body.username.trim().toLowerCase()
            : "";
        if (finalAccountType === "creator" && requestedUsername && !/^[a-z0-9_]{3,30}$/.test(requestedUsername)) {
            return res.status(400).json({ error: "Username must be 3 to 30 characters using letters, numbers, and underscores" });
        }
        if (finalAccountType === "business" && requestedUsername) {
            return res.status(400).json({ error: "Usernames are available for Creator accounts only" });
        }
        if (requestedUsername) {
            const usernameExists = await pool.query(
                "SELECT 1 FROM users WHERE LOWER(username) = $1",
                [requestedUsername]
            );
            if (usernameExists.rowCount > 0) {
                return res.status(409).json({ error: "That username is already taken" });
            }
        }

        const sequenceResult = await pool.query(
            "SELECT nextval('user_moderation_seq') AS seq"
        );
        const userModerationId = `Md-${sequenceResult.rows[0].seq}`;

        let referredBy = null;
        if (referralCode) {
            const refCheck = await pool.query(`SELECT id FROM users WHERE referral_code = $1`, [referralCode]);
            if (refCheck.rowCount > 0) {
                referredBy = refCheck.rows[0].id;
            }
        }

        // === START TRANSACTION: Create user + profile atomically ===
        client = await pool.connect();
        await client.query("BEGIN");
        transactionStarted = true;

        // 1. Create user
        const userResult = await client.query(
            `INSERT INTO users (
                name, email, password, moderator_id, moderator, 
                user_moderation_id, role, is_creator, referred_by, account_type, username
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             RETURNING id, name, email, moderator_id, moderator, user_moderation_id, role, account_type, username`,
            [name.trim(), email.toLowerCase(), hashedPassword, finalModeratorId, moderator || '', userModerationId, finalRole, finalAccountType === 'creator', referredBy, finalAccountType, requestedUsername || null]
        );

        const user = userResult.rows[0];

        // Temporarily disabled so SMTP availability cannot block signup.
        // await emailService.sendWelcomeEmail(email, name);

        if (finalAccountType === 'business') {
            // Create business profile
            await client.query(
                `INSERT INTO business_profiles (user_id, company_name, industry, created_at)
                 VALUES ($1, $2, $3, NOW())
                 ON CONFLICT (user_id) DO NOTHING`,
                [user.id, companyName || name, industry || 'Advertising & Sponsorships']
            );
        } else {
            // 2. Automatically create creators_page entry
            await client.query(
                `INSERT INTO creators_page (user_id, profile_image, bio, socials, updated_at)
                 VALUES ($1, $2, $3, $4, NOW())
                 ON CONFLICT (user_id) DO NOTHING`,
                [
                    user.id,
                    `https://placehold.co/400x400?text=${encodeURIComponent(name.charAt(0).toUpperCase())}`,
                    "Hey there! I just joined MyPaidPost",
                    {} // empty socials
                ]
            );
        }

        // Assign default subscription tiers for new creators if they don't already have any
        if (finalAccountType !== 'business') {
        try {
            const existingTiers = await client.query(
                `SELECT COUNT(*) FROM subscription_tiers WHERE creator_id = $1`,
                [user.id]
            );
            if (parseInt(existingTiers.rows[0].count) === 0) {
                const defaultTiers = [
                    {
                        name: "Monthly Membership",
                        price: 140,
                        interval: "month",
                        description: "Access to exclusive posts and early content.",
                        features: ["Exclusive posts", "Early access to content", "Direct messaging with creator"],
                    },
                    {
                        name: "Daily Membership",
                        price: 1,
                        interval: "day",
                        description: "Access to exclusive posts and early content.",
                        features: ["Exclusive posts", "Early access to content", "Direct messaging with creator"],
                    },
                ];

                for (const tier of defaultTiers) {
                    await client.query(
                        `INSERT INTO subscription_tiers (creator_id, name, price, interval, description, features)
                         VALUES ($1, $2, $3, $4, $5, $6)
                         ON CONFLICT DO NOTHING`,
                        [user.id, tier.name, tier.price, tier.interval, tier.description, JSON.stringify(tier.features)]
                    );
                }
                console.log(`[signup] Assigned default Monthly and Daily tiers for creator userId=${user.id}`);
            } else {
                console.log(`[signup] Creator userId=${user.id} already has ${existingTiers.rows[0].count} subscription tier(s)`);
            }
        } catch (tierErr) {
            console.error(`[signup] Failed to assign default subscription tiers for userId=${user.id}:`, tierErr);
            throw tierErr;
        }
        }

        await client.query("COMMIT");
        transactionStarted = false;
        client.release();
        client = null;

        console.log(`New ${finalAccountType} account signed up: ${name} (${email}) → ID: ${user.id}`);

        res.status(201).json({
            message: finalAccountType === "creator"
                ? "Account created successfully! You are now a creator."
                : "Business account created successfully.",
            user: {
                id: user.id,
                name: user.name,
                email: user.email,
                username: user.username || null,
                accountType: user.account_type,
                isCreator: finalAccountType === "creator",
                role: user.role
            }
        });

    } catch (error) {
        if (transactionStarted && client) await client.query("ROLLBACK").catch(() => {});
        if (error.code === "23505" && String(error.constraint || "").includes("username")) {
            res.status(409).json({ error: "That username is already taken" });
        } else if (error.code === "23505") {
            res.status(400).json({ error: "Email already exists" });
        } else {
            console.error("Signup error:", error);
            res.status(500).json({ error: "Server error", details: error.message });
        }
    } finally {
        if (client) client.release();
    }
});

// Login
app.post("/login", async (req, res) => {
    const { email, password } = req.body;
    try {
        const result = await pool.query(
            `SELECT u.*, bp.company_name, bp.industry, bp.logo_url
             FROM users u
             LEFT JOIN business_profiles bp ON u.id = bp.user_id
             WHERE u.email = $1`,
            [email.toLowerCase().trim()]
        );
        const user = result.rows[0];
        if (!user) {
            return res.status(400).json({ error: "Invalid email or password" });
        }
        const validPassword = await bcrypt.compare(password, user.password);
        if (!validPassword) {
            return res.status(400).json({ error: "Invalid email or password" });
        }
        if (user.account_status && user.account_status !== "active") {
            return res.status(403).json({
                error: "This account is currently restricted. Please contact support.",
                code: "ACCOUNT_RESTRICTED",
                accountStatus: user.account_status
            });
        }
        const token = jwt.sign({ id: user.id, email: user.email, role: user.role, accountType: user.account_type || 'creator' }, secretKey, { expiresIn: "7d" });
        res.json({
            message: "Login successful",
            token,
            user: {
                id: user.id,
                name: user.name,
                email: user.email,
                role: user.role,
                accountType: user.account_type || 'creator',
                account_type: user.account_type || 'creator',
                isCreator: user.account_type !== 'business' && (user.is_creator || false),
                username: user.username || null,
                companyName: user.company_name || null,
                credits: user.credits || 0
            }
        });
    } catch (error) {
        console.error("Login error:", error);
        res.status(500).json({ error: "Server error", details: error.message });
    }
});

// Forgot Password
app.post("/forgot-password", async (req, res) => {
    const { email } = req.body;
    console.log(`[Forgot Password] Request received for email: ${email}`);
    try {
        const result = await pool.query("SELECT * FROM users WHERE email = $1", [email]);
        const user = result.rows[0];
        if (!user) {
            console.log(`[Forgot Password] No user found for email: ${email}`);
            // Don't reveal if email exists or not for security
            return res.status(200).json({ message: "If an account with that email exists, a password reset link has been sent." });
        }

        console.log(`[Forgot Password] User found: ${user.email}, generating reset token`);

        // Generate reset token
        const resetToken = crypto.randomBytes(32).toString('hex');

        // Store reset token with expiry (1 hour)
        const expiry = new Date();
        expiry.setHours(expiry.getHours() + 1);

        await pool.query(
            `INSERT INTO password_resets (user_id, token, expires_at) VALUES ($1, $2, $3)
             ON CONFLICT (user_id) DO UPDATE SET token = $2, expires_at = $3`,
            [user.id, resetToken, expiry]
        );

        console.log(`[Forgot Password] Reset token generated and stored for user ${user.id}`);

        // Send reset email
        await emailService.sendPasswordResetEmail(email, resetToken);

        console.log(`[Forgot Password] Password reset email sent to: ${email}`);

        res.status(200).json({ message: "If an account with that email exists, a password reset link has been sent." });
    } catch (error) {
        console.error("Forgot password error:", error);
        res.status(500).json({ error: "Server error" });
    }
});

// Reset Password
app.post("/api/auth/reset-password", async (req, res) => {
    const { token, newPassword } = req.body;
    console.log("[Reset Password] Request received");
    try {
        const result = await pool.query("SELECT * FROM password_resets WHERE token = $1 AND expires_at > NOW()", [token]);
        if (result.rowCount === 0) {
            console.log(`[Reset Password] Invalid or expired token`);
            return res.status(400).json({ error: "Invalid or expired reset token" });
        }

        const userId = result.rows[0].user_id;
        console.log(`[Reset Password] Token valid, user ID: ${userId}`);

        const hashedPassword = await bcrypt.hash(newPassword, 10);

        await pool.query(
            `UPDATE users SET password = $1 WHERE id = $2`,
            [hashedPassword, userId]
        );

        console.log(`[Reset Password] Password updated for user ${userId}`);

        // Delete used reset token
        await pool.query(
            `DELETE FROM password_resets WHERE token = $1`,
            [token]
        );

        console.log(`[Reset Password] Reset token deleted`);

        res.status(200).json({ message: "Password has been reset successfully. You can now log in with your new password." });
    } catch (error) {
        console.error("Reset password error:", error);
        res.status(500).json({ error: "Server error" });
    }
});

// Verify token
// GET /verify — Fully compatible with your real database schema
app.get("/verify", authenticateToken, async (req, res) => {
  try {
    const userId = req.user.id;

    const result = await pool.query(
      `SELECT 
          u.id,
          u.name,
          u.email,
          u.bio,
          u.categories,
          u.role,
          u.is_creator,
          u.is_active_creator,
          u.badge_level,
          u.badge_downgrade_start,
          u.account_type,
          u.username,
          u.credits,
          cp.profile_image,
          cp.bio AS creator_bio,
          cp.socials,
          bp.company_name,
          bp.industry,
          bp.logo_url
       FROM users u
       LEFT JOIN creators_page cp ON u.id = cp.user_id
       LEFT JOIN business_profiles bp ON u.id = bp.user_id
       WHERE u.id = $1`,
      [userId]
    );

    if (result.rowCount === 0) {
      return res.status(404).json({ error: "User not found" });
    }

    const row = result.rows[0];

    // Determine final profile image (priority: creators_page → fallback placeholder)
    const finalProfileImage = row.profile_image || row.logo_url ||
      `https://placehold.co/400x400?text=${encodeURIComponent(row.name.charAt(0).toUpperCase())}`;

    const isBusiness = row.account_type === 'business';

    res.json({
      user: {
        id: row.id,
        name: row.name,
        email: row.email,
        bio: row.creator_bio || row.bio || "Hey there! I just joined MyPaidPost",
        categories: row.categories || [],
        profile_image: finalProfileImage,
        profileImage: finalProfileImage,
        isCreator: !isBusiness && (!!row.is_creator || !!row.profile_image),
        accountType: row.account_type || 'creator',
        account_type: row.account_type || 'creator',
        username: row.username || null,
        companyName: row.company_name || null,
        industry: row.industry || null,
        credits: row.credits || 0,
        role: row.role || "user",
        socials: row.socials || {},
        badge_level: row.badge_level || 0,
        badge_downgrade_start: row.badge_downgrade_start || null
      }
    });

  } catch (error) {
    console.error("Verify error:", error.message);
    res.status(500).json({ 
      error: "Server error", 
      details: process.env.NODE_ENV === 'development' ? error.message : undefined 
    });
  }
});

// PUT /profile — Safe profile update (email NEVER updated here)
app.put("/profile", authenticateToken, async (req, res) => {
  const userId = req.user.id;
  const { name, bio, categories, profile_image, username } = req.body;
  let client;
  let transactionStarted = false;

  try {
    const usernameWasProvided = Object.prototype.hasOwnProperty.call(req.body, "username");
    let normalizedUsername = null;
    if (usernameWasProvided) {
      const accountResult = await pool.query(
        "SELECT account_type FROM users WHERE id = $1",
        [userId]
      );
      if (accountResult.rowCount === 0) {
        return res.status(404).json({ error: "User not found" });
      }
      if ((accountResult.rows[0].account_type || "creator") !== "creator") {
        return res.status(403).json({ error: "Usernames are available for Creator accounts only" });
      }
      normalizedUsername = typeof username === "string" ? username.trim().toLowerCase() : "";
      if (normalizedUsername && !/^[a-z0-9_]{3,30}$/.test(normalizedUsername)) {
        return res.status(400).json({ error: "Username must be 3 to 30 characters using letters, numbers, and underscores" });
      }
      normalizedUsername = normalizedUsername || null;
    }

    // Start transaction — update both users and creators_page safely
    client = await pool.connect();
    await client.query("BEGIN");
    transactionStarted = true;

    // 1. Update users table (only safe fields — email is intentionally excluded)
    const userUpdate = await client.query(
      `UPDATE users 
       SET name = COALESCE($1, name),
           bio = COALESCE($2, bio),
           categories = COALESCE($3, categories),
           username = CASE WHEN $5 THEN $6 ELSE username END
       WHERE id = $4
       RETURNING id, name, email, bio, categories, role, username`,
      [name || null, bio || null, categories || null, userId, usernameWasProvided, normalizedUsername]
    );

    if (userUpdate.rowCount === 0) {
      await client.query("ROLLBACK");
      transactionStarted = false;
      return res.status(404).json({ error: "User not found" });
    }

    // 2. Update or create creators_page (profile image + creator bio)
    if (profile_image || bio !== undefined) {
      await client.query(
        `INSERT INTO creators_page (user_id, profile_image, bio, socials, updated_at)
         VALUES ($1, $2, $3, $4, NOW())
         ON CONFLICT (user_id) 
         DO UPDATE SET 
           profile_image = COALESCE(EXCLUDED.profile_image, creators_page.profile_image),
           bio = COALESCE(EXCLUDED.bio, creators_page.bio),
           socials = COALESCE(EXCLUDED.socials, creators_page.socials),
           updated_at = NOW()`,
        [userId, profile_image || null, bio || null, "{}"]
      );
    }

    await client.query("COMMIT");
    transactionStarted = false;
    client.release();
    client = null;

    // Return fresh user data
    const verifyResult = await pool.query(
      `SELECT 
          u.name, u.email, u.bio, u.categories, u.role, u.username,
          u.badge_level, u.badge_downgrade_start,
          cp.profile_image,
          cp.bio AS creator_bio,
          cp.socials
       FROM users u
       LEFT JOIN creators_page cp ON u.id = cp.user_id
       WHERE u.id = $1`,
      [userId]
    );

    const row = verifyResult.rows[0];
    const finalProfileImage = row.profile_image || 
      `https://placehold.co/400x400?text=${encodeURIComponent(row.name.charAt(0))}`;

    res.json({
      message: "Profile updated successfully!",
      user: {
        id: userId,
        name: row.name,
        email: row.email,
        username: row.username || null,
        bio: row.creator_bio || row.bio || "",
        categories: row.categories || [],
        profile_image: finalProfileImage,
        profileImage: finalProfileImage,
        isCreator: true,
        role: row.role,
        badge_level: row.badge_level || 0,
        badge_downgrade_start: row.badge_downgrade_start || null
      }
    });

  } catch (error) {
    if (transactionStarted && client) await client.query("ROLLBACK").catch(() => {});
    console.error("Profile update error:", error);
    if (error.code === "23505" && String(error.constraint || "").includes("username")) {
      res.status(409).json({ error: "That username is already taken" });
    } else if (error.code === "23505") {
      res.status(400).json({ error: "Email already in use (if changing email, use dedicated flow)" });
    } else {
      res.status(500).json({ 
        error: "Failed to update profile", 
        details: process.env.NODE_ENV === 'development' ? error.message : undefined 
      });
    }
  } finally {
    if (client) client.release();
  }
});

// PATCH /profile — Partial profile update (email NEVER updated here)
app.patch("/profile", authenticateToken, async (req, res) => {
  const userId = req.user.id;
  const { name, bio, categories, profile_image } = req.body;

  try {
    // Start transaction — update both users and creators_page safely
    await pool.query("BEGIN");

    // 1. Update users table (only safe fields — email is intentionally excluded)
    const userUpdate = await pool.query(
      `UPDATE users 
       SET name = COALESCE($1, name),
           bio = COALESCE($2, bio),
           categories = COALESCE($3, categories)
       WHERE id = $4
       RETURNING id, name, email, bio, categories, role`,
      [name || null, bio || null, categories || null, userId]
    );

    if (userUpdate.rowCount === 0) {
      await pool.query("ROLLBACK");
      return res.status(404).json({ error: "User not found" });
    }

    const updatedUser = userUpdate.rows[0];

    // 2. Update or create creators_page (profile image + creator bio)
    if (profile_image !== undefined || bio !== undefined) {
      await pool.query(
        `INSERT INTO creators_page (user_id, profile_image, bio, socials, updated_at)
         VALUES ($1, $2, $3, $4, NOW())
         ON CONFLICT (user_id) 
         DO UPDATE SET 
           profile_image = COALESCE(EXCLUDED.profile_image, creators_page.profile_image),
           bio = COALESCE(EXCLUDED.bio, creators_page.bio),
           socials = COALESCE(EXCLUDED.socials, creators_page.socials),
           updated_at = NOW()`,
        [userId, profile_image || null, bio || null, "{}"]
      );
    }

    await pool.query("COMMIT");

    // Return fresh user data
    const verifyResult = await pool.query(
      `SELECT 
          u.name, u.email, u.bio, u.categories, u.role,
          u.badge_level, u.badge_downgrade_start,
          cp.profile_image,
          cp.bio AS creator_bio,
          cp.socials
       FROM users u
       LEFT JOIN creators_page cp ON u.id = cp.user_id
       WHERE u.id = $1`,
      [userId]
    );

    const row = verifyResult.rows[0];
    const finalProfileImage = row.profile_image || 
      `https://placehold.co/400x400?text=${encodeURIComponent(row.name.charAt(0))}`;

    res.json({
      message: "Profile updated successfully!",
      user: {
        id: userId,
        name: row.name,
        email: row.email,
        bio: row.creator_bio || row.bio || "",
        categories: row.categories || [],
        profile_image: finalProfileImage,
        profileImage: finalProfileImage,
        isCreator: true,
        role: row.role,
        badge_level: row.badge_level || 0,
        badge_downgrade_start: row.badge_downgrade_start || null
      }
    });

  } catch (error) {
    await pool.query("ROLLBACK");
    console.error("Profile update error:", error);
    if (error.code === "23505") {
      res.status(400).json({ error: "Email already in use (if changing email, use dedicated flow)" });
    } else {
      res.status(500).json({ 
        error: "Failed to update profile", 
        details: process.env.NODE_ENV === 'development' ? error.message : undefined 
      });
    }
  }
});

// Creators Page Endpoint
app.put("/creators-page", authenticateToken, uploadLimiter, async (req, res) => {
    const { profile, bio, socials } = req.body;
    const userId = req.user.id;

    try {
        // Validate inputs
        if (!profile || !socials) {
            return res.status(400).json({ error: "Profile and socials are required" });
        }

        // Start transaction
        await pool.query("BEGIN");

        // Update bio in users table if provided
        if (bio) {
            await pool.query("UPDATE users SET bio = $1 WHERE id = $2", [bio, userId]);
        }

        // Check if user already has a creator page
        const existingCreator = await pool.query(
            "SELECT user_id FROM creators_page WHERE user_id = $1",
            [userId]
        );

        // Insert or update creators_page
        const creatorResult = await pool.query(
            `INSERT INTO creators_page (user_id, profile_image, socials)
             VALUES ($1, $2, $3)
             ON CONFLICT (user_id)
             DO UPDATE SET profile_image = $2, socials = $3, updated_at = CURRENT_TIMESTAMP
             RETURNING user_id, profile_image, socials`,
            [userId, profile, JSON.stringify(socials)]
        );

        // Replace the existing default tiers logic
if (existingCreator.rowCount === 0) {
    const defaultTiers = [
        {
            name: "Monthly Membership",
            price: 140,
            interval: "month",
            description: "Access to exclusive posts and early content.",
            features: ["Exclusive posts", "Early access to content", "Direct messaging with creator"],
        },
        {
            name: "Daily Membership",
            price: 1,
            interval: "day",
            description: "Access to exclusive posts and early content.",
            features: ["Exclusive posts", "Early access to content", "Direct messaging with creator"],
        },
    ];

    // Ensure exactly two tiers
    const existingTiers = await pool.query(
        `SELECT COUNT(*) FROM subscription_tiers WHERE creator_id = $1`,
        [userId]
    );
    if (parseInt(existingTiers.rows[0].count) > 0) {
        throw new Error("Creator already has tiers assigned");
    }

    for (const tier of defaultTiers) {
        await pool.query(
            `INSERT INTO subscription_tiers (creator_id, name, price, interval, description, features)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT DO NOTHING`,
            [userId, tier.name, tier.price, tier.interval, tier.description, JSON.stringify(tier.features)]
        );
    }
    console.log(`[creators-page] Assigned default Monthly and Daily tiers for creator userId=${userId}`);
}
        // Update user to mark as creator
        await pool.query(
            "UPDATE users SET is_creator = true WHERE id = $1",
            [userId]
        );

        // Commit transaction
        await pool.query("COMMIT");

        res.status(200).json({
            message: existingCreator.rowCount > 0 ? "Creator page updated successfully" : "Creator page created successfully",
            creatorsPage: {
                userId: creatorResult.rows[0].user_id,
                profile_image: creatorResult.rows[0].profile_image,
                socials: creatorResult.rows[0].socials,
            },
        });
    } catch (error) {
        await pool.query("ROLLBACK");
        console.error("[creators-page] Error:", error);
        res.status(500).json({
            error: "Failed to create or update creator page",
            details: process.env.NODE_ENV === 'development' ? error.message : undefined,
        });
    }
});


// Fetch Creators Page
app.get("/creators-page", authenticateToken, async (req, res) => {
    try {
        const result = await pool.query("SELECT profile_image, socials FROM creators_page WHERE user_id = $1", [req.user.id]);
        const creatorsPage = result.rows[0] || { profile_image: "", socials: {} };
        res.json({ creatorsPage });
    } catch (error) {
        console.error("Creators page fetch error:", error);
        res.status(500).json({ error: "Server error", details: error.message });
    }
});

// Upload Image
app.post("/upload-image", authenticateToken, uploadLimiter, upload.single("image"), async (req, res) => {
    try {
        const userId = req.user.id;
        const type = req.body.type;
        const file = req.file;

        if (!file) return res.status(400).json({ error: "No image provided" });

        const fileName = `${userId}/${type}-${Date.now()}.${file.mimetype.split("/")[1]}`;
        const { data, error } = await supabase.storage
            .from("users")
            .upload(fileName, file.buffer, { contentType: file.mimetype });
        if (error) {
            console.error("Supabase error details:", error);
            throw new Error(`Supabase upload failed: ${error.message}`);
        }

        const { data: urlData } = supabase.storage.from("users").getPublicUrl(fileName);
        const publicURL = urlData.publicUrl;

        res.set('Cache-Control', 'public, max-age=31536000'); // Cache for 1 year
        res.json({ url: publicURL });
    } catch (error) {
        console.error("Image upload error:", error);
        res.status(500).json({ error: error.message || "Failed to upload image" });
    }
});

// Create Post
app.post("/posts", authenticateToken, uploadLimiter, upload.fields([
    { name: "images", maxCount: 20 },
    { name: "video_url", maxCount: 1 },
    { name: "audio_url", maxCount: 1 }
]), async (req, res) => {
    const { type, title, caption, tags, isPremium, isDraft, scheduled, visibility } = req.body;
    const userId = req.user.id;
    const files = {
        images: req.files["images"] || [],
        video_url: req.files["video_url"] || [],
        audio_url: req.files["audio_url"] || []
    };

    try {
        const validTypes = ["image", "video", "audio", "article", "gallery"];
        if (!validTypes.includes(type)) {
            return res.status(400).json({ error: "Invalid post type" });
        }

        const limits = {
            image: { maxCount: 1, maxSize: 10 * 1024 * 1024 },
            video: { maxCount: 1, maxSize: 100 * 1024 * 1024 },
            audio: { maxCount: 1, maxSize: 50 * 1024 * 1024 },
            article: { maxCount: 1, maxSize: 10 * 1024 * 1024 },
            gallery: { maxCount: 20, maxSize: 10 * 1024 * 1024 }
        };

        const typeLimits = limits[type];
        let targetFiles = files.images;
        if (type === "video") targetFiles = files.video_url;
        if (type === "audio") targetFiles = files.audio_url;

        if (targetFiles.length > typeLimits.maxCount) {
            return res.status(400).json({ error: `Maximum ${typeLimits.maxCount} file(s) allowed for ${type}` });
        }
        for (const file of targetFiles) {
            if (file.size > typeLimits.maxSize) {
                return res.status(400).json({ error: `File size exceeds ${typeLimits.maxSize / 1024 / 1024}MB limit for ${type}` });
            }
            const allowedMime = type === "video" ? "video/" : type === "audio" ? "audio/" : "image/";
            if (!file.mimetype.startsWith(allowedMime)) {
                return res.status(400).json({ error: `Invalid file type for ${type}` });
            }
        }

        let fileUrls = [], videoUrl = null, audioUrl = null;
        for (const file of targetFiles) {
            const fileName = `${userId}/${type}-${Date.now()}-${Math.random().toString(36).substring(2, 8)}.${file.mimetype.split("/")[1]}`;
            const { data, error } = await supabase.storage
                .from("users")
                .upload(fileName, file.buffer, { contentType: file.mimetype });
            if (error) throw new Error(`File upload failed: ${error.message}`);
            const { data: urlData } = supabase.storage.from("users").getPublicUrl(fileName);
            if (type === "video") {
                videoUrl = urlData.publicUrl;
            } else if (type === "audio") {
                audioUrl = urlData.publicUrl;
            } else {
                fileUrls.push(urlData.publicUrl);
            }
        }

        let scheduledAt = null;
        if (scheduled && scheduled !== "") {
            const { date, time } = JSON.parse(scheduled);
            scheduledAt = new Date(`${date}T${time}:00Z`).toISOString();
            if (new Date(scheduledAt) < new Date()) {
                return res.status(400).json({ error: "Scheduled time must be in the future" });
            }
        }

        let readTime = null;
        if (type === "article" && caption) {
            const wordCount = caption.trim().split(/\s+/).length;
            readTime = Math.ceil(wordCount / 200);
        }

        const result = await pool.query(
            `INSERT INTO posts 
             (user_id, type, title, caption, tags, images, video_url, audio_url, is_premium, is_draft, scheduled_at, visibility, read_time, status)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
             RETURNING *`,
            [
                userId,
                type,
                title || "",
                caption || "",
                tags ? JSON.parse(tags) : [],
                JSON.stringify(fileUrls),
                videoUrl,
                audioUrl,
                isPremium === "true",
                isDraft === "true",
                scheduledAt,
                visibility || "public",
                readTime,
                'pending' // All new posts start as pending
            ]
        );

        const post = result.rows[0];
        res.set('Cache-Control', 'public, max-age=31536000'); // Cache for 1 year
        res.status(201).json({ message: "Post created", post });
    } catch (error) {
        console.error("Post creation error:", error);
        res.status(500).json({ error: "Failed to create post", details: error.message });
    }
});

// Fetch Posts
app.get("/posts", authenticateToken, async (req, res) => {
    const userId = req.user.id;
    try {
        const result = await pool.query(
            `SELECT 
               id, type, title, caption, array_to_json(tags) AS tags,
               images, video_url, audio_url, created_at, expires_at,
               is_draft, is_premium, scheduled_at, visibility, read_time, duration, status
             FROM posts
             WHERE user_id = $1 AND expires_at > NOW()
             ORDER BY created_at DESC`,
            [userId]
        );
        res.json({ posts: result.rows });
    } catch (error) {
        console.error("Post fetch error:", { message: error.message, stack: error.stack, userId });
        res.status(500).json({
            error: "Failed to fetch posts",
            details: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
});

// Fetch Public Posts for Explore Section
app.get("/explore", async (req, res) => {
    const { type = "all", category = "all", sort = "trending", limit = "20", offset = "0" } = req.query;

    const validTypes = ["all", "image", "video", "audio", "article", "gallery"];
    if (!validTypes.includes(type)) {
        return res.status(400).json({ error: "Invalid type" });
    }
    const parsedLimit = parseInt(limit);
    const parsedOffset = parseInt(offset);
    if (isNaN(parsedLimit) || parsedLimit < 1 || parsedLimit > 100) {
        return res.status(400).json({ error: "Limit must be between 1 and 100" });
    }
    if (isNaN(parsedOffset) || parsedOffset < 0) {
        return res.status(400).json({ error: "Offset must be non-negative" });
    }

    try {
        let query = `
            SELECT 
                p.id, p.user_id AS creator_id, p.type, p.title, p.caption, array_to_json(p.tags) AS tags, 
                p.images, p.video_url, p.audio_url, p.created_at, p.is_premium, p.visibility, 
                p.read_time, p.duration, p.status, p.is_copost, p.cohost_host_id,
                u.name AS creator_name, u.username AS creator_username, cp.profile_image AS creator_avatar, u.badge_level AS creator_badge_level,
                hu.name AS host_name, hu.username AS host_username, hcp.profile_image AS host_avatar,
                COUNT(DISTINCT l.id) AS likes, COUNT(DISTINCT c.id) AS comments,
                p.views, p.boost_multiplier, array_to_json(u.badges) AS creator_badges
            FROM posts p
            LEFT JOIN users u ON p.user_id = u.id
            LEFT JOIN creators_page cp ON p.user_id = cp.user_id
            LEFT JOIN users hu ON p.cohost_host_id = hu.id
            LEFT JOIN creators_page hcp ON p.cohost_host_id = hcp.user_id
            LEFT JOIN likes l ON p.id = l.post_id
            LEFT JOIN comments c ON p.id = c.post_id
            WHERE p.visibility = 'public' AND p.is_draft = FALSE AND p.expires_at > NOW() AND p.status IN ('pending', 'approved')
        `;
        const params = [];

        if (type !== "all") {
            query += ` AND p.type = $${params.length + 1}`;
            params.push(type);
        }
        if (category !== "all") {
            query += ` AND $${params.length + 1} = ANY(p.tags)`;
            params.push(category);
        }
        if (sort === "trending") {
            query += ` AND p.created_at > NOW() - INTERVAL '7 days'`;
        }

        query += `
            GROUP BY p.id, p.user_id, u.name, u.username, cp.profile_image, hu.name, hu.username, hcp.profile_image, p.views, p.boost_multiplier, u.badges, u.badge_level
        `;

        switch (sort) {
            case "newest":
                query += " ORDER BY p.boost_multiplier DESC, p.created_at DESC";
                break;
            case "most_popular":
                query += " ORDER BY p.boost_multiplier DESC, (COUNT(l.id) + COUNT(c.id)) DESC, p.created_at DESC";
                break;
            case "recommended":
                query += " ORDER BY p.boost_multiplier DESC, RANDOM()";
                break;
            case "trending":
            default:
                query += " ORDER BY p.boost_multiplier DESC, (COUNT(l.id) + COUNT(c.id)) DESC, p.created_at DESC";
                break;
        }

        query += ` LIMIT $${params.length + 1} OFFSET $${params.length + 2}`;
        params.push(parsedLimit, parsedOffset);

        const result = await pool.query(query, params);
        const posts = result.rows.map(post => ({
            id: post.id,
            creatorId: post.creator_id,
            type: post.type,
            title: post.title,
            caption: post.caption,
            tags: post.tags,
            images: post.images,
            video_url: post.video_url,
            audio_url: post.audio_url,
            created_at: post.created_at,
            isPremium: post.is_premium,
            visibility: post.visibility,
            creatorName: post.creator_name,
            creatorUsername: post.creator_username || null,
            creatorAvatar: post.creator_avatar || "https://placehold.co/40x40",
            creatorBadgeLevel: post.creator_badge_level || 0,
            likes: parseInt(post.likes) || 0,
            comments: parseInt(post.comments) || 0,
            views: parseInt(post.views) || 0,
            duration: post.duration,
            read_time: post.read_time,
            isLiked: false, // Default to false since user_id is not passed
            boost_multiplier: post.boost_multiplier,
            creator_badges: post.creator_badges || [],
            isCopost: post.is_copost || false,
            cohostHostId: post.cohost_host_id || null,
            hostName: post.host_name || null,
            hostUsername: post.host_username || null,
            hostAvatar: post.host_avatar || null
        }));

        const totalQuery = `
            SELECT COUNT(*) 
            FROM posts p 
            WHERE p.visibility = 'public' AND p.is_draft = FALSE AND p.expires_at > NOW() AND p.status IN ('pending', 'approved')
            ${type !== "all" ? "AND p.type = $1" : ""}
            ${category !== "all" ? `AND $${type !== "all" ? "2" : "1"} = ANY(p.tags)` : ""}
            ${sort === "trending" ? "AND p.created_at > NOW() - INTERVAL '7 days'" : ""}
        `;
        const totalParams = type !== "all" ? [type] : [];
        if (category !== "all") totalParams.push(category);
        const totalResult = await pool.query(totalQuery, totalParams);

        res.json({
            posts,
            pagination: {
                limit: parsedLimit,
                offset: parsedOffset,
                total: parseInt(totalResult.rows[0].count)
            }
        });
    } catch (error) {
        console.error("Explore fetch error:", error);
        res.status(500).json({ error: "Failed to fetch explore posts", details: error.message });
    }
});

// Get a single public post by ID
app.get("/post/:id", async (req, res) => {
    const postId = parseInt(req.params.id);

    if (isNaN(postId)) {
        return res.status(400).json({ error: "Invalid post ID" });
    }

    try {
        const result = await pool.query(
            `SELECT 
                p.id, p.user_id AS creator_id, p.type, p.title, p.caption, array_to_json(p.tags) AS tags,
                p.images, p.video_url, p.audio_url, p.created_at, p.is_premium, p.visibility,
                p.read_time, p.duration, p.status, u.name AS creator_name, cp.profile_image AS creator_avatar, u.badge_level AS creator_badge_level,
                COUNT(DISTINCT l.id) AS likes, COUNT(DISTINCT c.id) AS comments,
                p.views
             FROM posts p
             LEFT JOIN users u ON p.user_id = u.id
             LEFT JOIN creators_page cp ON p.user_id = cp.user_id
             LEFT JOIN likes l ON p.id = l.post_id
             LEFT JOIN comments c ON p.id = c.post_id
             WHERE p.id = $1 AND p.visibility = 'public' AND p.is_draft = FALSE AND p.expires_at > NOW() AND p.status IN ('pending', 'approved')
             GROUP BY p.id, p.user_id, p.type, p.title, p.caption, p.tags, p.images, p.video_url, p.audio_url, p.created_at, p.is_premium, p.visibility, p.read_time, p.duration, p.status, u.name, cp.profile_image, u.badge_level, p.views`,
            [postId]
        );

        if (result.rowCount === 0) {
            return res.status(404).json({ error: "Post not found or not accessible" });
        }

        const post = result.rows[0];

        res.json({
            id: post.id,
            creatorId: post.creator_id,
            type: post.type,
            title: post.title,
            caption: post.caption,
            tags: post.tags,
            images: post.images,
            video_url: post.video_url,
            audio_url: post.audio_url,
            created_at: post.created_at,
            isPremium: post.is_premium,
            visibility: post.visibility,
            creatorName: post.creator_name,
            creatorAvatar: post.creator_avatar || "https://placehold.co/40x40",
            creatorBadgeLevel: post.creator_badge_level || 0,
            likes: parseInt(post.likes) || 0,
            comments: parseInt(post.comments) || 0,
            views: parseInt(post.views) || 0,
            duration: post.duration,
            read_time: post.read_time,
        });
    } catch (error) {
        console.error("Single post fetch error:", error);
        res.status(500).json({ error: "Failed to fetch post", details: error.message });
    }
});

// Track View on Post
app.post("/posts/:id/view", authenticateToken, async (req, res) => {
    const postId = parseInt(req.params.id);
    const userId = req.user.id;

    try {
        // Validate post ID
        if (isNaN(postId)) {
            return res.status(400).json({ error: "Invalid post ID" });
        }

        // Check if post exists and is accessible
        const postResult = await pool.query(
            "SELECT id, views FROM posts WHERE id = $1 AND visibility = 'public' AND is_draft = FALSE AND expires_at > NOW() AND status IN ('pending', 'approved')",
            [postId]
        );
        if (postResult.rowCount === 0) {
            return res.status(404).json({ error: "Post not found or not accessible" });
        }

        // Check if user has already viewed the post
        const viewResult = await pool.query(
            "SELECT id FROM views WHERE user_id = $1 AND post_id = $2",
            [userId, postId]
        );

        if (viewResult.rowCount > 0) {
            return res.status(400).json({ error: "View already recorded for this post", views: postResult.rows[0].views });
        }

        // Start transaction to ensure atomicity
        await pool.query("BEGIN");

        // Increment views in posts table
        const newViews = (postResult.rows[0].views || 0) + 1;
        await pool.query(
            "UPDATE posts SET views = $1 WHERE id = $2",
            [newViews, postId]
        );

        // Record view in views table
        await pool.query(
            "INSERT INTO views (user_id, post_id) VALUES ($1, $2)",
            [userId, postId]
        );

        // Commit transaction
        await pool.query("COMMIT");

        res.json({ message: "View recorded", views: newViews });
    } catch (error) {
        await pool.query("ROLLBACK");
        console.error("View tracking error:", error);
        if (error.code === "23505") {
            return res.status(400).json({ error: "View already recorded for this post" });
        }
        res.status(500).json({ error: "Failed to record view", details: error.message });
    }
});

// Toggle Like on Post
app.post("/posts/:id/like", authenticateToken, async (req, res) => {
    const postId = parseInt(req.params.id);
    const userId = req.user.id;

    try {
        const postResult = await pool.query(
            "SELECT id FROM posts WHERE id = $1 AND visibility = 'public' AND is_draft = FALSE AND expires_at > NOW() AND status IN ('pending', 'approved')",
            [postId]
        );
        if (postResult.rowCount === 0) {
            return res.status(404).json({ error: "Post not found or not accessible" });
        }

        const likeResult = await pool.query(
            "SELECT id FROM likes WHERE user_id = $1 AND post_id = $2",
            [userId, postId]
        );

        if (likeResult.rowCount > 0) {
            await pool.query(
                "DELETE FROM likes WHERE user_id = $1 AND post_id = $2",
                [userId, postId]
            );
            const newLikeCount = await pool.query(
                "SELECT COUNT(*) AS count FROM likes WHERE post_id = $1",
                [postId]
            );
            res.json({ message: "Post unliked", likes: parseInt(newLikeCount.rows[0].count), isLiked: false });
        } else {
            await pool.query(
                "INSERT INTO likes (user_id, post_id) VALUES ($1, $2)",
                [userId, postId]
            );
            const newLikeCount = await pool.query(
                "SELECT COUNT(*) AS count FROM likes WHERE post_id = $1",
                [postId]
            );
            res.json({ message: "Post liked", likes: parseInt(newLikeCount.rows[0].count), isLiked: true });
        }
    } catch (error) {
        console.error("Like toggle error:", error);
        if (error.code === "23505") {
            return res.status(400).json({ error: "Like already exists" });
        }
        res.status(500).json({ error: "Failed to toggle like", details: error.message });
    }
});

// Fetch Comments for a Post
app.get("/posts/:id/comments", async (req, res) => {
    const postId = parseInt(req.params.id);
    const limit = 6;

    try {
        const postResult = await pool.query(
            "SELECT id FROM posts WHERE id = $1 AND visibility = 'public' AND is_draft = FALSE AND expires_at > NOW() AND status IN ('pending', 'approved')",
            [postId]
        );
        if (postResult.rowCount === 0) {
            return res.status(404).json({ error: "Post not found or not accessible" });
        }

        const result = await pool.query(
            `SELECT 
                c.id, c.content, c.created_at, 
                u.id AS user_id, u.name AS user_name, cp.profile_image AS user_avatar
             FROM comments c
             JOIN users u ON c.user_id = u.id
             LEFT JOIN creators_page cp ON u.id = cp.user_id
             WHERE c.post_id = $1
             ORDER BY c.created_at DESC
             LIMIT $2`,
            [postId, limit]
        );

        const comments = result.rows.map(comment => ({
            id: comment.id,
            content: comment.content,
            created_at: comment.created_at,
            user: {
                id: comment.user_id,
                name: comment.user_name,
                avatar: comment.user_avatar || "https://placehold.co/40x40"
            }
        }));

        const totalComments = await pool.query(
            "SELECT COUNT(*) AS count FROM comments WHERE post_id = $1",
            [postId]
        );

        res.json({
            comments,
            total: parseInt(totalComments.rows[0].count)
        });
    } catch (error) {
        console.error("Comments fetch error:", error);
        res.status(500).json({ error: "Failed to fetch comments", details: error.message });
    }
});

// Add Comment to a Post
app.post("/posts/:id/comments", authenticateToken, async (req, res) => {
    const postId = parseInt(req.params.id);
    const userId = req.user.id;
    const { content } = req.body;

    try {
        if (!content || content.trim().length === 0) {
            return res.status(400).json({ error: "Comment content is required" });
        }
        if (content.length > 500) {
            return res.status(400).json({ error: "Comment cannot exceed 500 characters" });
        }

        const postResult = await pool.query(
            "SELECT id FROM posts WHERE id = $1 AND visibility = 'public' AND is_draft = FALSE AND expires_at > NOW() AND status IN ('pending', 'approved')",
            [postId]
        );
        if (postResult.rowCount === 0) {
            return res.status(404).json({ error: "Post not found or not accessible" });
        }

        const result = await pool.query(
            `INSERT INTO comments (user_id, post_id, content)
             VALUES ($1, $2, $3)
             RETURNING id, content, created_at`,
            [userId, postId, content.trim()]
        );

        const userResult = await pool.query(
            "SELECT u.id, u.name, cp.profile_image FROM users u LEFT JOIN creators_page cp ON u.id = cp.user_id WHERE u.id = $1",
            [userId]
        );

        const comment = {
            id: result.rows[0].id,
            content: result.rows[0].content,
            created_at: result.rows[0].created_at,
            user: {
                id: userResult.rows[0].id,
                name: userResult.rows[0].name,
                avatar: userResult.rows[0].profile_image || "https://placehold.co/40x40"
            }
        };

        const newCommentCount = await pool.query(
            "SELECT COUNT(*) AS count FROM comments WHERE post_id = $1",
            [postId]
        );

        res.status(201).json({
            message: "Comment added",
            comment,
            comments: parseInt(newCommentCount.rows[0].count)
        });
    } catch (error) {
        console.error("Comment creation error:", error);
        res.status(500).json({ error: "Failed to add comment", details: error.message });
    }
});

// Fetch Creator Profile by Name
app.get("/creator/:creatorName", async (req, res) => {
    const { creatorName } = req.params;
    const userId = req.user?.id;
    const creatorIdentifier = creatorName.toLowerCase();

    try {
        const creatorResult = await pool.query(
            `SELECT 
               u.id, u.name, u.username, u.bio, u.categories, u.badge_level, u.is_active_creator,
               cp.profile_image, cp.socials
             FROM users u
             LEFT JOIN creators_page cp ON u.id = cp.user_id
             WHERE LOWER(u.username) = $1
                OR LOWER(u.name) = $1
                OR LOWER(REPLACE(u.name, ' ', '-')) = $1
             ORDER BY CASE WHEN LOWER(u.username) = $1 THEN 0 ELSE 1 END
             LIMIT 1`,
            [creatorIdentifier]
        );

        if (creatorResult.rowCount === 0) {
            return res.status(404).json({ error: "Creator not found" });
        }

        const creator = creatorResult.rows[0];
        const isCreator = !!creator.profile_image || !!creator.socials;

        if (!isCreator) {
            return res.status(404).json({ error: "User is not a creator" });
        }

        const postsResult = await pool.query(
            `SELECT 
               p.id, p.user_id AS author_id, p.type, p.title, p.caption, array_to_json(p.tags) AS tags,
               p.images, p.video_url, p.audio_url, p.created_at, p.expires_at, p.is_premium,
               p.visibility, p.read_time, p.duration, p.status, p.is_copost, p.cohost_host_id,
               u.name AS author_name, u.username AS author_username, cp.profile_image AS author_avatar,
               hu.name AS host_name, hu.username AS host_username, hcp.profile_image AS host_avatar,
               COUNT(DISTINCT l.id) AS likes, 
               COUNT(DISTINCT c.id) AS comments, p.views
             FROM posts p
             JOIN users u ON p.user_id = u.id
             LEFT JOIN creators_page cp ON p.user_id = cp.user_id
             LEFT JOIN users hu ON p.cohost_host_id = hu.id
             LEFT JOIN creators_page hcp ON p.cohost_host_id = hcp.user_id
             LEFT JOIN likes l ON p.id = l.post_id
             LEFT JOIN comments c ON p.id = c.post_id
             WHERE (p.user_id = $1 OR p.cohost_host_id = $1)
               AND p.visibility = 'public' 
               AND p.is_draft = FALSE 
               AND p.expires_at > NOW() 
               AND p.status IN ('pending', 'approved')
             GROUP BY p.id, p.views, u.name, u.username, cp.profile_image, hu.name, hu.username, hcp.profile_image
             ORDER BY p.created_at DESC
             LIMIT 20`,
            [creator.id]
        );

        let subscriptionStatus = null;
        let subscriptionDebug = null;
        if (userId) {
            const subResult = await pool.query(
                `SELECT plan, end_date, amount, payment_method, payment_status
                 FROM subscriptions
                 WHERE user_id = $1 AND creator_id = $2 AND end_date > CURRENT_DATE AND payment_status = 'completed'`,
                [userId, creator.id]
            );
            if (subResult.rowCount > 0) {
                subscriptionStatus = {
                    plan: subResult.rows[0].plan,
                    daysLeft: Math.ceil((new Date(subResult.rows[0].end_date) - new Date()) / (1000 * 60 * 60 * 24)),
                    amount: subResult.rows[0].amount,
                    payment_method: subResult.rows[0].payment_method,
                    payment_status: subResult.rows[0].payment_status
                };
            } else if (process.env.NODE_ENV === 'development') {
                subscriptionDebug = {
                    userId: userId,
                    creatorId: creator.id,
                    rowCount: subResult.rowCount,
                    rows: subResult.rows
                };
            }
        }

        const stats = {
            posts: postsResult.rowCount,
            subscribers: 0,
            views: postsResult.rows.reduce((sum, post) => sum + (parseInt(post.views) || 0), 0)
        };

        const badgeData = await getCreatorBadgeData(creator.id);
        stats.subscribers = badgeData.activeSubscribers;

        const response = {
            creator: {
                id: creator.id,
                name: creator.name,
                username: creator.username || null,
                bio: creator.bio || "",
                categories: creator.categories || [],
                badge_level: badgeData.effectiveLevel,
                badge: badgeData.badge,
                badgeDowngradeStart: badgeData.badgeDowngradeStart,
                is_active_creator: creator.is_active_creator,
                profileImage: creator.profile_image || "https://placehold.co/200x200",
                socials: creator.socials || {}
            },
            posts: postsResult.rows.map(post => ({
                id: post.id,
                authorId: post.author_id,
                type: post.type,
                title: post.title,
                caption: post.caption,
                tags: post.tags,
                images: post.images,
                video_url: post.video_url,
                audio_url: post.audio_url,
                created_at: post.created_at,
                expires_at: post.expires_at,
                isPremium: post.is_premium,
                read_time: post.read_time,
                duration: post.duration,
                likes: parseInt(post.likes) || 0,
                comments: parseInt(post.comments) || 0,
                views: parseInt(post.views) || 0,
                isCopost: post.is_copost || false,
                cohostHostId: post.cohost_host_id || null,
                authorName: post.author_name || null,
                authorUsername: post.author_username || null,
                authorAvatar: post.author_avatar || null,
                hostName: post.host_name || null,
                hostUsername: post.host_username || null,
                hostAvatar: post.host_avatar || null
            })),
            stats,
            subscriptionStatus
        };

        if (subscriptionDebug) {
            response.subscriptionDebug = subscriptionDebug;
        }

        res.json(response);
    } catch (error) {
        console.error("Creator fetch error:", error);
        res.status(500).json({ error: "Failed to fetch creator profile", details: error.message });
    }
});

// Simple in-memory cache for top creators (module-scoped)
const topCreatorsCache = global.topCreatorsCache || new Map();
global.topCreatorsCache = topCreatorsCache;

// GET /top-creators — paginated, filterable, sortable, optional personalization
app.get("/top-creators", async (req, res) => {
    try {
        const { category = "all", sort = "followers_desc", limit = "20", offset = "0", recommended } = req.query;
        const parsedLimit = Math.min(parseInt(limit, 10) || 20, 100);
        const parsedOffset = Math.max(parseInt(offset, 10) || 0, 0);
        if (isNaN(parsedLimit) || parsedLimit < 1) return res.status(400).json({ error: "Invalid limit" });
        if (isNaN(parsedOffset) || parsedOffset < 0) return res.status(400).json({ error: "Invalid offset" });

        const allowedCategories = ["all", "sports", "gaming", "education", "finance", "cooking", "lifestyle"];
        if (!allowedCategories.includes(category.toLowerCase())) return res.status(400).json({ error: "Invalid category" });

        const allowedSort = ["followers_desc", "subscribers_desc", "trending", "newest", "recommended"];
        if (!allowedSort.includes(sort)) return res.status(400).json({ error: "Invalid sort" });

        const recFlag = (recommended === "true" || recommended === true || recommended === "1");
        const userId = req.user?.id;

        if (recFlag && !userId) return res.status(401).json({ error: "Authentication required for recommended results" });

        // Cache key includes authenticated user when applicable
        const cacheKey = JSON.stringify({ category: category.toLowerCase(), sort, limit: parsedLimit, offset: parsedOffset, rec: !!recFlag, userId: userId || null });
        const cached = topCreatorsCache.get(cacheKey);
        if (cached && cached.expires > Date.now()) {
            return res.json(cached.data);
        }

        // Build base query: select creators (users that have an entry in creators_page)
        let baseQuery = `
            SELECT
                u.id,
                u.name,
                u.bio,
                u.categories,
                cp.profile_image,
                cp.socials,
                u.badge_level AS stored_badge_level,
                -- subscriber_count: active paid subscriptions
                COALESCE(COUNT(DISTINCT s.user_id) FILTER (WHERE s.end_date > CURRENT_DATE AND s.payment_status = 'completed'), 0) AS subscriber_count,
                -- followers_count: users who followed the creator (separate from paid subscribers)
                (SELECT COUNT(*) FROM followers WHERE following_id = u.id) AS followers_count,
                COALESCE(SUM(p.views) FILTER (WHERE p.expires_at > NOW()), 0) AS total_views,
                COALESCE(mt.min_price, 499) AS monthly_tier_price,
                MAX(p.created_at) AS last_post_at
            FROM users u
            JOIN creators_page cp ON u.id = cp.user_id
            LEFT JOIN subscriptions s ON s.creator_id = u.id
            LEFT JOIN posts p ON p.user_id = u.id
            LEFT JOIN (
                SELECT creator_id, MIN(price) AS min_price
                FROM subscription_tiers
                WHERE interval = 'month'
                GROUP BY creator_id
            ) mt ON mt.creator_id = u.id
        `;

        const whereClauses = [];
        const params = [];

        if (category.toLowerCase() !== 'all') {
            params.push(category.toLowerCase());
            whereClauses.push(`$${params.length} = ANY(u.categories)`);
        }

        // If personalized, prefer creators with overlapping categories
        if (recFlag) {
            const userRes = await pool.query('SELECT categories FROM users WHERE id = $1', [userId]);
            const userCats = userRes.rows[0]?.categories || [];
            if (Array.isArray(userCats) && userCats.length > 0) {
                params.push(userCats);
                whereClauses.push(`u.categories && $${params.length}::text[]`);
            }
        }

        const groupBy = ` GROUP BY u.id, u.name, u.bio, u.categories, cp.profile_image, cp.socials, u.badge_level, mt.min_price`;

        // Default ordering: by subscribers (paid subscriptions)
        let orderClause = ' ORDER BY subscriber_count DESC';
        if (sort === 'followers_desc') orderClause = ' ORDER BY followers_count DESC';
        else if (sort === 'subscribers_desc') orderClause = ' ORDER BY subscriber_count DESC';
        else if (sort === 'newest') orderClause = ' ORDER BY u.created_at DESC';
        else if (sort === 'trending') orderClause = ' ORDER BY total_views DESC';
        else if (sort === 'recommended') orderClause = ' ORDER BY subscriber_count DESC';

        const whereSQL = whereClauses.length ? ' WHERE ' + whereClauses.join(' AND ') : '';

        // Pagination params
        params.push(parsedLimit, parsedOffset);
        const pagination = ` LIMIT $${params.length - 1} OFFSET $${params.length}`;

        const finalQuery = baseQuery + whereSQL + groupBy + orderClause + pagination;

        const result = await pool.query(finalQuery, params);

        const creators = result.rows.map(r => ({
            id: r.id,
            name: r.name,
            bio: r.bio || '',
            categories: r.categories || [],
            profileImage: r.profile_image || 'https://placehold.co/200x200',
            socials: r.socials || {},
            badge_level: Math.max(parseInt(r.stored_badge_level) || 0, calculateBadgeLevel(parseInt(r.subscriber_count) || 0)),
            badge: (() => {
                const level = Math.max(parseInt(r.stored_badge_level) || 0, calculateBadgeLevel(parseInt(r.subscriber_count) || 0));
                const badge = BADGE_INFO[level] || BADGE_INFO[0];
                return {
                    level,
                    name: badge.name,
                    color: badge.color,
                    monthlyCredits: badge.credits
                };
            })(),
            followersCount: parseInt(r.followers_count) || 0,
            subscriberCount: parseInt(r.subscriber_count) || 0,
            totalViews: parseInt(r.total_views) || 0,
            monthlyTierPrice: parseInt(r.monthly_tier_price) || 499,
            lastPostAt: r.last_post_at
        }));

        const response = { creators, pagination: { limit: parsedLimit, offset: parsedOffset, count: creators.length } };

        // Cache results for short time (30s)
        topCreatorsCache.set(cacheKey, { expires: Date.now() + 30 * 1000, data: response });

        return res.json(response);
    } catch (error) {
        console.error('[top-creators] Error:', error);
        return res.status(500).json({ error: 'Failed to fetch top creators', details: error.message });
    }
});

// Get Subscription Tiers Endpoint
app.get("/creators/:creatorId/subscription-tiers", authenticateToken, async (req, res) => {
    const { creatorId } = req.params;
    try {
        const creatorResult = await pool.query(
            "SELECT user_id FROM creators_page WHERE user_id = $1",
            [creatorId]
        );
        if (creatorResult.rowCount === 0) {
            return res.status(404).json({ error: "Creator not found" });
        }
        const tiersResult = await pool.query(
            `SELECT id, name, price, interval, description, features
             FROM subscription_tiers
             WHERE creator_id = $1`,
            [creatorId]
        );
        const tiers = tiersResult.rows.map((tier) => ({
            id: tier.id,
            name: tier.name,
            price: parseFloat(tier.price),
            interval: tier.interval,
            description: tier.description,
            features: tier.features,
        }));
        res.status(200).json({ tiers });
    } catch (error) {
        console.error("[subscription-tiers] Error:", error);
        res.status(500).json({
            error: "Failed to fetch subscription tiers",
            details: process.env.NODE_ENV === 'development' ? error.message : undefined,
        });
    }
});

app.put("/creators/:creatorId/subscription-tiers/:tierId", authenticateToken, async (req, res) => {
    const { creatorId, tierId } = req.params;
    const { price } = req.body;
    const userId = req.user.id;

    try {
        // Validate creatorId and user ownership
        if (parseInt(creatorId) !== userId) {
            return res.status(403).json({ error: "Unauthorized: You can only update your own tiers" });
        }
        if (isNaN(creatorId) || isNaN(tierId)) {
            return res.status(400).json({ error: "Invalid creator or tier ID" });
        }

        // Validate price
        const parsedPrice = parseFloat(price);
        if (isNaN(parsedPrice) || parsedPrice < 1) {
            return res.status(400).json({ error: "Price must be at least 1 KES" });
        }

        // Verify tier exists and is Monthly or Daily
        const tierResult = await pool.query(
            `SELECT interval FROM subscription_tiers WHERE id = $1 AND creator_id = $2`,
            [tierId, creatorId]
        );
        if (tierResult.rowCount === 0) {
            return res.status(404).json({ error: "Tier not found or not owned by creator" });
        }
        const tier = tierResult.rows[0];
        if (!['month', 'day'].includes(tier.interval)) {
            return res.status(400).json({ error: "Only Monthly or Daily tiers can be updated" });
        }

        // Update only price
        const result = await pool.query(
            `UPDATE subscription_tiers
             SET price = $1, updated_at = CURRENT_TIMESTAMP
             WHERE id = $2 AND creator_id = $3
             RETURNING id, name, price, interval, description, features`,
            [parsedPrice, tierId, creatorId]
        );

        res.json({ message: "Tier price updated successfully", tier: result.rows[0] });
    } catch (error) {
        console.error("Error updating subscription tier:", error);
        res.status(500).json({ error: "Internal server error" });
    }
});

// Fetch User Subscriptions
app.get("/subscriptions", authenticateToken, async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT 
                s.creator_id,
                u.name AS creator_name,
                cp.profile_image AS avatar_url,
                s.plan,
                s.end_date - CURRENT_DATE AS days_left,
                s.amount,
                s.payment_method,
                s.payment_status
            FROM subscriptions s
            JOIN users u ON s.creator_id = u.id
            LEFT JOIN creators_page cp ON u.id = cp.user_id
            WHERE s.user_id = $1 AND s.end_date > CURRENT_DATE AND s.payment_status = 'completed'
            ORDER BY s.end_date DESC
        `, [req.user.id]);
        res.json(result.rows);
    } catch (error) {
        console.error("Subscriptions fetch error:", error);
        res.status(500).json({ error: "Failed to fetch subscriptions", details: error.message });
    }
});

// Fetch Subscriber Count for a Creator (Public)
app.get("/creators/:creatorId/subscriber-count", async (req, res) => {
    const { creatorId } = req.params;

    try {
        // Validate creatorId
        if (isNaN(creatorId)) {
            return res.status(400).json({ error: "Invalid creator ID" });
        }

        // Verify creator exists
        const creatorResult = await pool.query(
            `SELECT id FROM users u JOIN creators_page cp ON u.id = cp.user_id WHERE u.id = $1`,
            [creatorId]
        );
        if (creatorResult.rowCount === 0) {
            return res.status(404).json({ error: "Creator not found" });
        }

        // Query to count active subscribers
        const result = await pool.query(
            `SELECT COUNT(*) AS count
             FROM subscriptions
             WHERE creator_id = $1 
             AND end_date > CURRENT_DATE 
             AND payment_status = 'completed'`,
            [creatorId]
        );

        res.json({ subscriberCount: parseInt(result.rows[0].count) });
    } catch (error) {
        console.error("Subscriber count fetch error:", error);
        res.status(500).json({ error: "Failed to fetch subscriber count", details: error.message });
    }
});

// GET /creators/:id/followers - Get followers of a creator
app.get("/creators/:id/followers", async (req, res) => {
    const creatorId = parseInt(req.params.id);
    
    try {
        // Validate creatorId
        if (isNaN(creatorId)) {
            return res.status(400).json({ error: "Invalid creator ID" });
        }

        const result = await pool.query(`
            SELECT u.id, u.name, cp.profile_image AS avatar_url, cp.bio
            FROM followers f
            JOIN users u ON f.follower_id = u.id
            LEFT JOIN creators_page cp ON u.id = cp.user_id
            WHERE f.following_id = $1
            ORDER BY f.created_at DESC
        `, [creatorId]);

        res.json(result.rows);
    } catch (error) {
        console.error("Fetch creator followers error:", error);
        res.status(500).json({ error: "Failed to fetch followers", details: error.message });
    }
});

// Fetch Total Likes, Comments, Views, Revenue, and Subscribers for a Creator
app.get("/creators/:creatorId/stats", authenticateToken, async (req, res) => {
    const { creatorId } = req.params;
    const userId = req.user.id;

    try {
        // Validate creatorId
        if (isNaN(creatorId)) {
            return res.status(400).json({ error: "Invalid creator ID" });
        }

        // Ensure the authenticated user is the creator
        if (parseInt(creatorId) !== userId) {
            return res.status(403).json({ error: "Unauthorized: You can only view your own stats" });
        }

        // Verify creator exists
        const creatorResult = await pool.query(
            `SELECT id FROM users u JOIN creators_page cp ON u.id = cp.user_id WHERE u.id = $1`,
            [creatorId]
        );
        if (creatorResult.rowCount === 0) {
            return res.status(404).json({ error: "Creator not found" });
        }

        // Query to aggregate likes, comments, views, revenue, and subscribers
        const statsQuery = `
            SELECT 
                COALESCE(SUM(p.views), 0) AS total_views,
                COALESCE(COUNT(DISTINCT l.id), 0) AS total_likes,
                COALESCE(COUNT(DISTINCT c.id), 0) AS total_comments,
                COALESCE(SUM(CASE WHEN s.payment_status = 'completed' THEN s.amount ELSE 0 END), 0) AS total_revenue,
                COALESCE(COUNT(DISTINCT CASE WHEN s.payment_status = 'completed' AND s.end_date > CURRENT_DATE THEN s.user_id ELSE NULL END), 0) AS total_subscribers
            FROM posts p
            LEFT JOIN likes l ON p.id = l.post_id
            LEFT JOIN comments c ON p.id = c.post_id
            LEFT JOIN subscriptions s ON s.creator_id = p.user_id
            WHERE p.user_id = $1 
                AND p.visibility = 'public' 
                AND p.is_draft = FALSE 
                AND p.expires_at > NOW()
                AND p.status IN ('pending', 'approved')
            GROUP BY p.user_id
        `;
        const statsResult = await pool.query(statsQuery, [creatorId]);

        // Extract the aggregated stats
        const stats = {
            totalSubscribers: parseInt(statsResult.rows[0].total_subscribers) || 0,
            totalViews: parseInt(statsResult.rows[0].total_views) || 0,
            totalLikes: parseInt(statsResult.rows[0].total_likes) || 0,
            totalComments: parseInt(statsResult.rows[0].total_comments) || 0,
            totalRevenue: parseFloat(statsResult.rows[0].total_revenue) || 0
        };

        // Respond with the stats
        res.json({ stats });
    } catch (error) {
        console.error("Creator stats fetch error:", error);
        res.status(500).json({ error: "Failed to fetch creator stats", details: error.message });
    }
});

// Fetch Total Likes, Comments, and Views for a Specific Post
app.get("/posts/:postId/stats", async (req, res) => {
    const postId = parseInt(req.params.postId);

    try {
        // Validate postId
        if (isNaN(postId)) {
            return res.status(400).json({ error: "Invalid post ID" });
        }

        // Query to aggregate likes, comments, and views
        const statsQuery = `
            SELECT 
                COALESCE(p.views, 0) AS total_views,
                COALESCE(COUNT(DISTINCT l.id), 0) AS total_likes,
                COALESCE(COUNT(DISTINCT c.id), 0) AS total_comments
            FROM posts p
            LEFT JOIN likes l ON p.id = l.post_id
            LEFT JOIN comments c ON p.id = c.post_id
            WHERE p.id = $1 
                AND p.visibility = 'public' 
                AND p.is_draft = FALSE 
                AND p.expires_at > NOW() 
                AND p.status IN ('pending', 'approved')
            GROUP BY p.id, p.views
        `;
        const statsResult = await pool.query(statsQuery, [postId]);

        if (statsResult.rowCount === 0) {
            return res.status(404).json({ error: "Post not found or not accessible" });
        }

        // Extract the aggregated stats
        const stats = {
            totalLikes: parseInt(statsResult.rows[0].total_likes) || 0,
            totalComments: parseInt(statsResult.rows[0].total_comments) || 0,
            totalViews: parseInt(statsResult.rows[0].total_views) || 0
        };

        // Respond with the stats
        res.json({ stats });
    } catch (error) {
        console.error("Post stats fetch error:", error);
        res.status(500).json({ error: "Failed to fetch post stats", details: error.message });
    }
});

// Fetch Active Subscribers for a Creator
app.get("/creators/:creatorId/subscribers", authenticateToken, async (req, res) => {
    const { creatorId } = req.params;
    const userId = req.user.id;

    try {
        // Ensure the authenticated user is the creator
        if (parseInt(creatorId) !== userId) {
            return res.status(403).json({ error: "Unauthorized: You can only view your own subscribers" });
        }

        // Validate creatorId
        if (isNaN(creatorId)) {
            return res.status(400).json({ error: "Invalid creator ID" });
        }

        // Query to fetch active subscribers
        const result = await pool.query(`
            SELECT 
                s.user_id,
                u.name AS subscriber_name,
                cp.profile_image AS avatar_url,
                s.plan,
                s.start_date,
                s.end_date - CURRENT_DATE AS days_left,
                s.amount,
                s.payment_method,
                s.payment_status
            FROM subscriptions s
            JOIN users u ON s.user_id = u.id
            LEFT JOIN creators_page cp ON u.id = cp.user_id
            WHERE s.creator_id = $1 
                AND s.end_date > CURRENT_DATE 
                AND s.payment_status = 'completed'
            ORDER BY s.end_date DESC
        `, [creatorId]);

        res.json(result.rows);
    } catch (error) {
        console.error("Subscribers fetch error:", error);
        res.status(500).json({ error: "Failed to fetch subscribers", details: error.message });
    }
});
// Toggle Bookmark on Post
app.post("/posts/:id/bookmark", authenticateToken, async (req, res) => {
    const postId = parseInt(req.params.id);
    const userId = req.user.id;

    try {
        const postResult = await pool.query(
            "SELECT id FROM posts WHERE id = $1 AND visibility = 'public' AND is_draft = FALSE AND expires_at > NOW()",
            [postId]
        );
        if (postResult.rowCount === 0) {
            return res.status(404).json({ error: "Post not found or not accessible" });
        }

        const bookmarkResult = await pool.query(
            "SELECT id FROM bookmarks WHERE user_id = $1 AND post_id = $2",
            [userId, postId]
        );

        if (bookmarkResult.rowCount > 0) {
            await pool.query(
                "DELETE FROM bookmarks WHERE user_id = $1 AND post_id = $2",
                [userId, postId]
            );
            res.json({ message: "Post unbookmarked", isBookmarked: false });
        } else {
            await pool.query(
                "INSERT INTO bookmarks (user_id, post_id) VALUES ($1, $2)",
                [userId, postId]
            );
            res.json({ message: "Post bookmarked", isBookmarked: true });
        }
    } catch (error) {
        console.error("Bookmark toggle error:", error);
        if (error.code === "23505") {
            return res.status(400).json({ error: "Bookmark already exists" });
        }
        res.status(500).json({ error: "Failed to toggle bookmark", details: error.message });
    }
});

// Track Share Action on Post
app.post("/posts/:id/share", authenticateToken, async (req, res) => {
    const postId = parseInt(req.params.id);
    const userId = req.user.id;

    try {
        const postResult = await pool.query(
            "SELECT id, shares FROM posts WHERE id = $1 AND visibility = 'public' AND is_draft = FALSE AND expires_at > NOW()",
            [postId]
        );
        if (postResult.rowCount === 0) {
            return res.status(404).json({ error: "Post not found or not accessible" });
        }

        const newShares = (postResult.rows[0].shares || 0) + 1;
        await pool.query(
            "UPDATE posts SET shares = $1 WHERE id = $2",
            [newShares, postId]
        );

        res.json({ message: "Post shared", shares: newShares });
    } catch (error) {
        console.error("Share action error:", error);
        res.status(500).json({ error: "Failed to share post", details: error.message });
    }
});

// Fetch Bookmarked Posts
app.get("/bookmarks", authenticateToken, async (req, res) => {
    const userId = req.user.id;
    const { limit = "20", offset = "0" } = req.query;

    const parsedLimit = parseInt(limit);
    const parsedOffset = parseInt(offset);
    if (isNaN(parsedLimit) || parsedLimit < 1 || parsedLimit > 100) {
        return res.status(400).json({ error: "Limit must be between 1 and 100" });
    }
    if (isNaN(parsedOffset) || parsedOffset < 0) {
        return res.status(400).json({ error: "Offset must be non-negative" });
    }

    try {
        const query = `
            SELECT 
                p.id, p.user_id AS creator_id, p.type, p.title, p.caption, array_to_json(p.tags) AS tags,
                p.images, p.video_url, p.audio_url, p.created_at, p.is_premium, p.visibility,
                p.read_time, p.duration, u.name AS creator_name, cp.profile_image AS creator_avatar, u.badge_level AS creator_badge_level,
                COUNT(DISTINCT l.id) AS likes, COUNT(DISTINCT c.id) AS comments,
                p.views,
                TRUE AS is_bookmarked,
                MAX(b.created_at) AS bookmark_created_at
            FROM bookmarks b
            JOIN posts p ON b.post_id = p.id
            LEFT JOIN users u ON p.user_id = u.id
            LEFT JOIN creators_page cp ON p.user_id = cp.user_id
            LEFT JOIN likes l ON p.id = l.post_id
            LEFT JOIN comments c ON p.id = c.post_id
            WHERE b.user_id = $1 AND p.visibility = 'public' AND p.is_draft = FALSE AND p.expires_at > NOW()
            GROUP BY p.id, p.user_id, u.name, cp.profile_image, p.views
            ORDER BY bookmark_created_at DESC
            LIMIT $2 OFFSET $3
        `;
        const result = await pool.query(query, [userId, parsedLimit, parsedOffset]);

        const posts = result.rows.map(post => ({
            id: post.id,
            creatorId: post.creator_id,
            type: post.type,
            title: post.title,
            caption: post.caption,
            tags: post.tags,
            images: post.images,
            video_url: post.video_url,
            audio_url: post.audio_url,
            created_at: post.created_at,
            isPremium: post.is_premium,
            visibility: post.visibility,
            creatorName: post.creator_name,
            creatorAvatar: post.creator_avatar || "https://placehold.co/40x40",
            creatorBadgeLevel: post.creator_badge_level || 0,
            likes: parseInt(post.likes) || 0,
            comments: parseInt(post.comments) || 0,
            views: parseInt(post.views) || 0,
            duration: post.duration,
            read_time: post.read_time,
            isLiked: false,
            isBookmarked: post.is_bookmarked
        }));

        const totalQuery = `
            SELECT COUNT(*) 
            FROM bookmarks b
            JOIN posts p ON b.post_id = p.id
            WHERE b.user_id = $1 AND p.visibility = 'public' AND p.is_draft = FALSE AND p.expires_at > NOW()
        `;
        const totalResult = await pool.query(totalQuery, [userId]);

        res.json({
            posts,
            pagination: {
                limit: parsedLimit,
                offset: parsedOffset,
                total: parseInt(totalResult.rows[0].count)
            }
        });
    } catch (error) {
        console.error("Bookmarks fetch error:", error);
        res.status(500).json({ error: "Failed to fetch bookmarked posts", details: error.message });
    }
});

// Fetch Moderators
app.get("/moderators", async (req, res) => {
    try {
        const result = await pool.query(
            "SELECT user_moderation_id, name FROM users WHERE user_moderation_id IS NOT NULL ORDER BY name"
        );
        res.json({ moderators: result.rows });
    } catch (error) {
        console.error("Fetch moderators error:", error);
        res.status(500).json({ error: "Failed to fetch moderators", details: error.message });
    }
});

// Report a Post
app.post("/posts/:postId/report", authenticateToken, async (req, res) => {
    const postId = parseInt(req.params.postId);
    const userId = req.user.id;
    const { creatorId, reason, message, timestamp } = req.body;

    try {
        // Validate inputs
        if (isNaN(postId)) {
            return res.status(400).json({ error: "Invalid post ID" });
        }
        if (!reason || typeof reason !== 'string' || reason.trim().length === 0) {
            return res.status(400).json({ error: "Reason is required" });
        }
        const validReasons = ["spam", "harassment", "inappropriate", "copyright", "hate_speech", "privacy", "other"];
        if (!validReasons.includes(reason.trim().toLowerCase())) {
            return res.status(400).json({ error: "Invalid reason. Must be one of: " + validReasons.join(", ") });
        }
        if (!timestamp || isNaN(Date.parse(timestamp))) {
            return res.status(400).json({ error: "Invalid timestamp" });
        }
        if (message && (typeof message !== 'string' || message.length > 500)) {
            return res.status(400).json({ error: "Message cannot exceed 500 characters" });
        }
        if (!creatorId || isNaN(creatorId)) {
            return res.status(400).json({ error: "Invalid creator ID" });
        }

        // Verify post exists and is accessible
        const postResult = await pool.query(
            "SELECT id, user_id FROM posts WHERE id = $1 AND visibility = 'public' AND is_draft = FALSE AND expires_at > NOW()",
            [postId]
        );
        if (postResult.rowCount === 0) {
            return res.status(404).json({ error: "Post not found or not accessible" });
        }

        // Verify creatorId matches post's user_id
        if (parseInt(postResult.rows[0].user_id) !== parseInt(creatorId)) {
            return res.status(400).json({ error: "Creator ID does not match post" });
        }

        // Check for duplicate report
        const reportResult = await pool.query(
            "SELECT id FROM reports WHERE post_id = $1 AND reporter_id = $2",
            [postId, userId]
        );
        if (reportResult.rowCount > 0) {
            return res.status(403).json({ error: "You have already reported this post" });
        }

        // Sanitize message
        const sanitizedMessage = message ? message.trim() : null;

        // Insert report
        const result = await pool.query(
            `INSERT INTO reports (post_id, creator_id, reporter_id, reason, message, timestamp, status)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             RETURNING id, post_id, creator_id, reporter_id, reason, message, timestamp, status, created_at`,
            [postId, creatorId, userId, reason.trim().toLowerCase(), sanitizedMessage, timestamp, 'pending']
        );

        const report = result.rows[0];

        // TODO: Add to moderation queue (e.g., Redis, RabbitMQ)
        console.log(`Report ${report.id} queued for moderation: Post ID ${postId}, Reason: ${reason}`);

        res.status(201).json({
            message: "Report submitted successfully",
            reportId: report.id
        });
    } catch (error) {
        console.error("Report submission error:", error);
        if (error.code === "23505") {
            return res.status(403).json({ error: "You have already reported this post" });
        }
        if (error.code === "23503") {
            return res.status(400).json({ error: "Invalid post or creator ID" });
        }
        res.status(500).json({
            error: "Failed to submit report",
            details: process.env.NODE_ENV === 'development' ? error.message : undefined
        });
    }
});

// New endpoint: Fetch Earnings Data
app.get("/creators/:creatorId/earnings", authenticateToken, async (req, res) => {
    const { creatorId } = req.params;
    const userId = req.user.id;

    try {
        // Validate creatorId
        if (isNaN(creatorId)) {
            return res.status(400).json({ error: "Invalid creator ID" });
        }

        // Ensure the authenticated user is the creator
        if (parseInt(creatorId) !== userId) {
            return res.status(403).json({ error: "Unauthorized: You can only view your own earnings" });
        }

        // Verify creator exists
        const creatorResult = await pool.query(
            `SELECT id FROM users u JOIN creators_page cp ON u.id = cp.user_id WHERE u.id = $1`,
            [creatorId]
        );
        if (creatorResult.rowCount === 0) {
            return res.status(404).json({ error: "Creator not found" });
        }

        // Query earnings data
        const earningsQuery = `
            SELECT 
                COALESCE(SUM(CASE WHEN (t.type = 'subscription' OR t.type = 'referral_commission' OR t.type = 'referral_fee' OR t.type = 'platform_fee') AND t.status = 'completed' THEN t.amount ELSE 0 END), 0) AS total_earnings,
                COALESCE(SUM(CASE WHEN (t.type = 'subscription' OR t.type = 'referral_commission' OR t.type = 'referral_fee' OR t.type = 'platform_fee') AND t.status = 'completed' AND NOT EXISTS (
                    SELECT 1 FROM transactions p WHERE p.type = 'payout' AND p.status = 'completed' AND p.created_at >= t.created_at
                ) THEN t.amount ELSE 0 END), 0) AS pending_payout,
                COALESCE(SUM(CASE WHEN t.type = 'referral_commission' AND t.status = 'completed' THEN t.amount ELSE 0 END), 0) AS total_referral_earnings,
                COALESCE(SUM(CASE WHEN t.type = 'referral_commission' AND t.status = 'completed' AND NOT EXISTS (
                    SELECT 1 FROM transactions p WHERE p.type = 'payout' AND p.status = 'completed' AND p.created_at >= t.created_at
                ) THEN t.amount ELSE 0 END), 0) AS pending_referral_payout,
                (SELECT t.amount FROM transactions t WHERE t.creator_id = $1 AND t.type = 'payout' AND t.status = 'completed' 
                 ORDER BY t.created_at DESC LIMIT 1) AS last_payout,
                (SELECT t.created_at FROM transactions t WHERE t.creator_id = $1 AND t.type = 'payout' AND t.status = 'completed' 
                 ORDER BY t.created_at DESC LIMIT 1) AS last_payout_date
            FROM transactions t
            WHERE t.creator_id = $1
        `;
        const earningsResult = await pool.query(earningsQuery, [creatorId]);

        // Query transaction history
        const transactionsQuery = `
            SELECT 
                t.created_at AS date,
                t.type,
                t.description,
                t.amount,
                t.status
            FROM transactions t
            WHERE t.creator_id = $1
            ORDER BY t.created_at DESC
            LIMIT 50
        `;
        const transactionsResult = await pool.query(transactionsQuery, [creatorId]);

        // Format response
        const response = {
            totalEarnings: parseFloat(earningsResult.rows[0].total_earnings) || 0,
            pendingPayout: parseFloat(earningsResult.rows[0].pending_payout) || 0,
            totalReferralEarnings: parseFloat(earningsResult.rows[0].total_referral_earnings) || 0,
            pendingReferralPayout: parseFloat(earningsResult.rows[0].pending_referral_payout) || 0,
            lastPayout: parseFloat(earningsResult.rows[0].last_payout) || 0,
            lastPayoutDate: earningsResult.rows[0].last_payout_date ? earningsResult.rows[0].last_payout_date.toISOString() : null,
            transactions: transactionsResult.rows.map(t => ({
                date: t.date.toISOString(),
                type: t.type.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase()),
                description: t.description,
                amount: parseFloat(t.amount),
                status: t.status.charAt(0).toUpperCase() + t.status.slice(1)
            }))
        };

        res.json(response);
    } catch (error) {
        console.error("Earnings fetch error:", error);
        res.status(500).json({ error: "Failed to fetch earnings data", details: error.message });
    }
});

// Request Payout
app.post("/creators/:creatorId/payouts/request", authenticateToken, async (req, res) => {
    const { creatorId } = req.params;
    const userId = req.user.id;
    const { amount } = req.body;

    try {
        console.log(`➡️ Payout request received: creatorId=${creatorId}, amount=${amount}`);

        // Validate creatorId
        if (isNaN(creatorId)) {
            console.error('Invalid creator ID:', creatorId);
            return res.status(400).json({ error: "Invalid creator ID" });
        }

        // Ensure the authenticated user is the creator
        if (parseInt(creatorId) !== userId) {
            console.error('Unauthorized access: userId=', userId, 'creatorId=', creatorId);
            return res.status(403).json({ error: "Unauthorized: You can only request payouts for yourself" });
        }

        // Verify creator exists
        const creatorResult = await pool.query(
            `SELECT id FROM users u JOIN creators_page cp ON u.id = cp.user_id WHERE u.id = $1`,
            [creatorId]
        );
        if (creatorResult.rowCount === 0) {
            console.error('Creator not found:', creatorId);
            return res.status(404).json({ error: "Creator not found" });
        }

        // Validate amount
        const parsedAmount = parseInt(amount, 10);
        if (isNaN(parsedAmount) || parsedAmount <= 0) {
            console.error('Invalid payout amount:', amount);
            return res.status(400).json({ error: "Invalid payout amount" });
        }

        // Check payout settings
        const settingsResult = await pool.query(
            `SELECT payment_method, payout_threshold, mpesa_phone FROM payout_settings WHERE creator_id = $1`,
            [creatorId]
        );
        const settings = settingsResult.rows[0] || { payout_threshold: 10, payment_method: 'mpesa', mpesa_phone: null };
        if (parsedAmount < settings.payout_threshold) {
            console.error(`Payout amount ${parsedAmount} below threshold ${settings.payout_threshold}`);
            return res.status(400).json({ error: `Payout amount must be at least KES ${settings.payout_threshold}` });
        }

        const mpesaMinimum = parseInt(process.env.MPESA_B2C_MINIMUM_AMOUNT || '10', 10);
        if (settings.payment_method === 'mpesa' && parsedAmount < mpesaMinimum) {
            console.error(`Payout amount ${parsedAmount} below M-Pesa minimum ${mpesaMinimum}`);
            return res.status(400).json({ error: `M-Pesa payouts require a minimum amount of KES ${mpesaMinimum}` });
        }

        // Check pending payout balance
        const balanceQuery = `
            SELECT COALESCE(SUM(CASE WHEN (t.type = 'subscription' OR t.type = 'referral_commission' OR t.type = 'referral_fee' OR t.type = 'platform_fee') AND t.status = 'completed' AND NOT EXISTS (
                SELECT 1 FROM transactions p WHERE p.type = 'payout' AND p.status = 'completed' AND p.created_at >= t.created_at
            ) THEN t.amount ELSE 0 END), 0) AS pending_payout
            FROM transactions t
            WHERE t.creator_id = $1
        `;
        const balanceResult = await pool.query(balanceQuery, [creatorId]);
        const pendingPayout = parseInt(balanceResult.rows[0].pending_payout, 10) || 0;
        if (parsedAmount > pendingPayout) {
            console.error(`Requested amount ${parsedAmount} exceeds pending balance ${pendingPayout}`);
            return res.status(400).json({ error: "Requested amount exceeds available balance" });
        }

        // Start transaction
        await pool.query("BEGIN");

        // Insert pending payout transaction
        const payoutTransactionId = `PAYOUT-${Date.now()}-${Math.random().toString(36).substring(2, 8)}`;
        const insertResult = await pool.query(
            `INSERT INTO transactions (creator_id, type, amount, status, transaction_id, description, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, NOW()) RETURNING id`,
            [
                creatorId,
                'payout',
                -parsedAmount, // Negative for payout
                'pending',
                payoutTransactionId,
                `Payout request to ${settings.payment_method}`
            ]
        );
        const transactionDbId = insertResult.rows[0].id;
        console.log(`✅ Payout transaction created: ID=${payoutTransactionId}, DB ID=${transactionDbId}`);

        // Process payout based on method
        if (settings.payment_method === 'mpesa') {
            if (!settings.mpesa_phone || !/^254\d{9}$/.test(settings.mpesa_phone)) {
                console.error('Invalid M-Pesa phone:', settings.mpesa_phone);
                await pool.query("ROLLBACK");
                return res.status(400).json({ error: "Invalid or missing M-Pesa phone number in settings (must be in 254XXXXXXXXX format)" });
            }

            console.log('🔐 Fetching M-Pesa access token...');
            const token = await getAccessToken();
            console.log('✅ Access token acquired');

            console.log('🔑 Generating security credential...');
            const securityCredential = env.SECURITY_CREDENTIAL; // Assume this is pre-generated and stored securely
            console.log('✅ Security credential generated');

            const b2cEndpoint = process.env.MPESA_ENV === 'sandbox'
                ? 'https://sandbox.safaricom.co.ke/mpesa/b2c/v1/paymentrequest'
                : 'https://api.safaricom.co.ke/mpesa/b2c/v1/paymentrequest';

            const payload = {
                InitiatorName: process.env.MPESA_INITIATOR_NAME,
                SecurityCredential: securityCredential,
                CommandID: 'BusinessPayment',
                Amount: parsedAmount,
                PartyA: process.env.PAYBILL_NUMBER,
                PartyB: settings.mpesa_phone,
                Remarks: `Payout for creator ID ${creatorId}`,
                QueueTimeOutURL: process.env.MPESA_B2C_TIMEOUT_URL,
                ResultURL: process.env.MPESA_B2C_CALLBACK_URL,
                Occasion: ''
            };
            console.log('📤 B2C Payload:', JSON.stringify(payload, null, 2));

            const response = await axios.post(b2cEndpoint, payload, {
                headers: {
                    Authorization: `Bearer ${token}`,
                    'Content-Type': 'application/json'
                }
            });
            console.log('📥 B2C Response:', JSON.stringify(response.data, null, 2));

            if (response.data.ResponseCode !== '0') {
                console.error('M-Pesa B2C request failed:', response.data.ResponseDescription);
                await pool.query(
                    "UPDATE transactions SET status = 'failed', description = $1 WHERE id = $2",
                    [`Payout failed: ${response.data.ResponseDescription}`, transactionDbId]
                );
                await pool.query("COMMIT");
                return res.status(500).json({ error: "M-Pesa B2C request failed", details: response.data.ResponseDescription });
            }

            // Update transaction with M-Pesa OriginatorConversationID
            await pool.query(
                "UPDATE transactions SET transaction_id = $1 WHERE id = $2",
                [response.data.OriginatorConversationID, transactionDbId]
            );
            console.log(`✅ M-Pesa B2C payout initiated: OriginatorConversationID=${response.data.OriginatorConversationID}`);
        } else {
            console.error(`Payout method '${settings.payment_method}' not supported`);
            await pool.query("ROLLBACK");
            return res.status(501).json({ error: `Payout method '${settings.payment_method}' not yet supported` });
        }

        await pool.query("COMMIT");
        console.log(`✅ Payout request completed: transactionId=${payoutTransactionId}`);

        res.status(201).json({ message: "Payout requested successfully", transactionId: payoutTransactionId });
    } catch (error) {
        await pool.query("ROLLBACK");
        console.error("Payout request error:", error.message, error.stack);
        res.status(500).json({ error: "Failed to request payout", details: error.message });
    }
});

// B2C Callback Endpoint
app.post("/api/mpesa/b2c_callback", async (req, res) => {
    let client;
    let transactionStarted = false;
    try {
        console.log('📥 Received B2C callback:', JSON.stringify(req.body, null, 2));
        const result = req.body.Body?.Result || req.body.Result;
        if (!result || typeof result.ResultCode === 'undefined') {
            console.error("Invalid B2C callback structure:", JSON.stringify(req.body, null, 2));
            return res.status(400).json({ error: "Invalid callback data" });
        }

        const { ResultCode, ResultDesc, OriginatorConversationID, TransactionID } = result;
        const status = (ResultCode === 0 || ResultCode === '0') ? 'completed' : 'failed';

        // Find the transaction by OriginatorConversationID
        client = await pool.connect();
        await client.query("BEGIN");
        transactionStarted = true;
        const transResult = await client.query(
            "SELECT id, creator_id, amount, type, description FROM transactions WHERE transaction_id = $1 AND type IN ('payout', 'cohost_refund') AND status = 'pending' FOR UPDATE",
            [OriginatorConversationID]
        );
        if (transResult.rowCount === 0) {
            console.warn("Ignoring duplicate or unknown B2C callback for OriginatorConversationID:", OriginatorConversationID);
            await client.query("ROLLBACK");
            transactionStarted = false;
            return res.sendStatus(200);
        }

        const transactionId = transResult.rows[0].id;

        // Update transaction status and M-Pesa TransactionID
        await client.query(
            "UPDATE transactions SET status = $1, transaction_id = $2, description = $3 WHERE id = $4 AND status = 'pending'",
            [status, TransactionID || OriginatorConversationID, `${transResult.rows[0].type === 'cohost_refund' ? 'Co-host refund' : 'Payout'} ${status}: ${ResultDesc}`, transactionId]
        );

        if (transResult.rows[0].type === "cohost_refund") {
            const requestId = transResult.rows[0].description.match(/CoHost refund request #(\d+)/i)?.[1];
            if (requestId) {
                await client.query(
                    "UPDATE cohost_requests SET payment_status = $1 WHERE id = $2 AND payment_status = 'refunding'",
                    [status === "completed" ? "refunded" : "held", requestId]
                );
            }
        }
        await client.query("COMMIT");
        transactionStarted = false;
        console.log(`✅ B2C payout ${status} for transaction ID ${transactionId}: ${ResultDesc}`);

        res.sendStatus(200);
    } catch (error) {
        if (transactionStarted && client) await client.query("ROLLBACK").catch(() => {});
        console.error("B2C callback processing error:", error.message, error.stack);
        res.status(500).json({ error: "Failed to process callback" });
    } finally {
        if (client) client.release();
    }
});

// New endpoint: Update Payout Settings
app.put("/creators/:creatorId/payout-settings", authenticateToken, async (req, res) => {
    const { creatorId } = req.params;
    const userId = req.user.id;
    const { payment_method, payout_threshold, email_notifications, mpesa_phone } = req.body;

    try {
        // Validate creatorId
        if (isNaN(creatorId)) {
            return res.status(400).json({ error: "Invalid creator ID" });
        }

        // Ensure the authenticated user is the creator
        if (parseInt(creatorId) !== userId) {
            return res.status(403).json({ error: "Unauthorized: You can only update your own payout settings" });
        }

        // Verify creator exists
        const creatorResult = await pool.query(
            `SELECT id FROM users u JOIN creators_page cp ON u.id = cp.user_id WHERE u.id = $1`,
            [creatorId]
        );
        if (creatorResult.rowCount === 0) {
            return res.status(404).json({ error: "Creator not found" });
        }

        // Validate inputs
        const validMethods = ['mpesa', 'bank', 'paypal', 'stripe'];
        if (!validMethods.includes(payment_method)) {
            return res.status(400).json({ error: "Invalid payment method" });
        }
        const parsedThreshold = parseInt(payout_threshold, 10);
        if (isNaN(parsedThreshold) || parsedThreshold < 1) {
            return res.status(400).json({ error: "Payout threshold must be at least KES 1" });
        }
        if (typeof email_notifications !== 'boolean') {
            return res.status(400).json({ error: "Email notifications must be a boolean" });
        }
        if (payment_method === 'mpesa') {
            if (!mpesa_phone || !/^254\d{9}$/.test(mpesa_phone)) {
                return res.status(400).json({ error: "Invalid or missing M-Pesa phone number (must be in 254XXXXXXXXX format)" });
            }
        }

        // Upsert payout settings
        const result = await pool.query(
            `INSERT INTO payout_settings (creator_id, payment_method, payout_threshold, email_notifications, mpesa_phone)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (creator_id)
             DO UPDATE SET payment_method = $2, payout_threshold = $3, email_notifications = $4, mpesa_phone = $5
             RETURNING *`,
            [creatorId, payment_method, parsedThreshold, email_notifications, payment_method === 'mpesa' ? mpesa_phone : null]
        );

        res.json({ message: "Payout settings updated", settings: result.rows[0] });
    } catch (error) {
        console.error("Payout settings update error:", error);
        res.status(500).json({ error: "Failed to update payout settings", details: error.message });
    }
});

// Get Payout Settings (public — hides sensitive fields unless requester is owner or admin)
app.get("/creators/:creatorId/payout-settings", async (req, res) => {
    const { creatorId } = req.params;
    const authHeader = req.headers.authorization || "";
    let requesterId = null;
    let requesterRole = null;
    if (authHeader.startsWith("Bearer ")) {
        try {
            const decoded = jwt.verify(authHeader.split("Bearer ")[1], secretKey);
            requesterId = decoded.id;
            requesterRole = decoded.role;
        } catch (e) {
            // ignore invalid token — treat as unauthenticated
        }
    }

    try {
        if (isNaN(creatorId)) return res.status(400).json({ error: "Invalid creator ID" });

        // Verify creator exists
        const creatorResult = await pool.query(
            `SELECT u.id FROM users u JOIN creators_page cp ON u.id = cp.user_id WHERE u.id = $1`,
            [creatorId]
        );
        if (creatorResult.rowCount === 0) return res.status(404).json({ error: "Creator not found" });

        const result = await pool.query(
            `SELECT payment_method, payout_threshold, email_notifications, mpesa_phone FROM payout_settings WHERE creator_id = $1`,
            [creatorId]
        );

        const row = result.rows[0] || null;
        const defaults = { payment_method: 'mpesa', payout_threshold: 50, email_notifications: true, mpesa_phone: null };
        const settings = row ? {
            payment_method: row.payment_method,
            payout_threshold: row.payout_threshold,
            email_notifications: row.email_notifications,
            mpesa_phone: row.mpesa_phone
        } : defaults;

        // Hide sensitive phone unless requester is the owner or admin
        if (!(parseInt(creatorId) === requesterId || requesterRole === 'admin')) {
            settings.mpesa_phone = null;
        }

        res.json({ settings });
    } catch (error) {
        console.error("Payout settings fetch error:", error);
        res.status(500).json({ error: "Failed to fetch payout settings", details: error.message });
    }
});

// New endpoint: Export Transaction History
app.get("/creators/:creatorId/transactions/export", authenticateToken, async (req, res) => {
    const { creatorId } = req.params;
    const userId = req.user.id;

    try {
        // Validate creatorId
        if (isNaN(creatorId)) {
            return res.status(400).json({ error: "Invalid creator ID" });
        }

        // Ensure the authenticated user is the creator
        if (parseInt(creatorId) !== userId) {
            return res.status(403).json({ error: "Unauthorized: You can only export your own transactions" });
        }

        // Verify creator exists
        const creatorResult = await pool.query(
            `SELECT id FROM users u JOIN creators_page cp ON u.id = cp.user_id WHERE u.id = $1`,
            [creatorId]
        );
        if (creatorResult.rowCount === 0) {
            return res.status(404).json({ error: "Creator not found" });
        }

        // Fetch transactions
        const transactionsQuery = `
            SELECT 
                t.created_at AS date,
                t.type,
                t.description,
                t.amount,
                t.status
            FROM transactions t
            WHERE t.creator_id = $1
            ORDER BY t.created_at DESC
        `;
        const transactionsResult = await pool.query(transactionsQuery, [creatorId]);

        // Generate CSV
        const headers = ['Date', 'Type', 'Description', 'Amount', 'Status'];
        const rows = transactionsResult.rows.map(t => [
            t.date.toISOString().split('T')[0],
            t.type.charAt(0).toUpperCase() + t.type.slice(1),
            `"${t.description.replace(/"/g, '""')}"`, // Escape quotes
            t.amount.toFixed(2),
            t.status.charAt(0).toUpperCase() + t.status.slice(1)
        ]);
        const csv = [headers.join(','), ...rows.map(row => row.join(','))].join('\n');

        res.setHeader('Content-Type', 'text/csv');
        res.setHeader('Content-Disposition', `attachment; filename="transactions-${creatorId}-${Date.now()}.csv"`);
        res.send(csv);
    } catch (error) {
        console.error("Transaction export error:", error);
        res.status(500).json({ error: "Failed to export transactions", details: error.message });
    }
});

// ===================================================================
// REQ-08 to REQ-17: REFERRAL, CREDIT, BOOST, BADGE, RETENTION SYSTEM
// ===================================================================

// ---- Helper: Generate unique referral code ----
function generateReferralCode(userId, name) {
    const base = name.replace(/[^a-zA-Z0-9]/g, '').toLowerCase().slice(0, 6);
    const hash = crypto.createHash('md5').update(`${userId}-${Date.now()}`).digest('hex').slice(0, 5);
    return `${base}${hash}`;
}

// ---- Helper: Check if a creator is active (REQ-09) ----
async function isCreatorActive(userId) {
    const result = await pool.query(
        `SELECT is_active_creator, last_sale_at, active_until, created_at FROM users WHERE id = $1`,
        [userId]
    );
    if (result.rowCount === 0) return false;
    const user = result.rows[0];
    
    // New users are active for first 30 days
    if (user.created_at && (Date.now() - new Date(user.created_at).getTime()) < 30 * 24 * 60 * 60 * 1000) {
        return true;
    }
    // Paid reactivation (active_until)
    if (user.active_until && new Date(user.active_until) > new Date()) {
        return true;
    }
    // Has made a sale in last 30 days
    if (user.last_sale_at && (Date.now() - new Date(user.last_sale_at).getTime()) < 30 * 24 * 60 * 60 * 1000) {
        return true;
    }
    return false;
}

// ---- Helper: Determine whether a referred creator is active ----
function isReferralActive(referral) {
    if (referral.is_active_creator) {
        return true;
    }
    if (referral.active_until && new Date(referral.active_until) > new Date()) {
        return true;
    }
    if (referral.last_sale_at && (Date.now() - new Date(referral.last_sale_at).getTime()) < 30 * 24 * 60 * 60 * 1000) {
        return true;
    }
    if (referral.created_at && (Date.now() - new Date(referral.created_at).getTime()) < 30 * 24 * 60 * 60 * 1000 && referral.sales_count > 0) {
        return true;
    }
    return false;
}

// ---- Helper: Count active referrals for a referrer (REQ-08) ----
async function countActiveReferrals(referrerId) {
    const result = await pool.query(
        `SELECT u.id, u.last_sale_at, u.active_until, u.created_at, u.is_active_creator,
                COALESCE(s.sales_count, 0) as sales_count
         FROM users u
         LEFT JOIN (
             SELECT creator_id, COUNT(*) as sales_count
             FROM transactions
             WHERE type = 'subscription' AND status = 'completed'
             GROUP BY creator_id
         ) s ON s.creator_id = u.id
         WHERE u.referred_by = $1`,
        [referrerId]
    );

    let activeCount = 0;
    for (const ref of result.rows) {
        if (isReferralActive(ref)) {
            activeCount++;
        }
    }
    return activeCount;
}

async function getReferralDetails(referrerId) {
    const referralsResult = await pool.query(
        `SELECT u.id, u.name, u.email, u.created_at, u.last_sale_at, u.active_until,
                u.referral_code, u.is_active_creator,
                COALESCE(t.sales_count, 0) AS sales_count,
                COALESCE(t.sales_total, 0) AS sales_total,
                t.last_sale_date
         FROM users u
         LEFT JOIN (
             SELECT creator_id,
                    COUNT(*) AS sales_count,
                    SUM(amount) AS sales_total,
                    MAX(created_at) AS last_sale_date
             FROM transactions
             WHERE type = 'subscription' AND status = 'completed'
             GROUP BY creator_id
         ) t ON t.creator_id = u.id
         WHERE u.referred_by = $1
         ORDER BY u.created_at DESC`,
        [referrerId]
    );

    return referralsResult.rows.map(ref => {
        const isActive = isReferralActive(ref);
        const salesCount = parseInt(ref.sales_count, 10) || 0;
        const salesTotal = parseFloat(ref.sales_total) || 0;
        const lastSaleDate = ref.last_sale_date ? new Date(ref.last_sale_date) : null;
        const createdAtDate = ref.created_at ? new Date(ref.created_at) : null;

        const hasSales = salesCount > 0;
        const recentSale = lastSaleDate && (Date.now() - lastSaleDate.getTime()) < 30 * 24 * 60 * 60 * 1000;
        const activeUntilValid = ref.active_until && new Date(ref.active_until) > new Date();
        const newUserWithin30 = createdAtDate && (Date.now() - createdAtDate.getTime()) < 30 * 24 * 60 * 60 * 1000 && hasSales;

        const checks = {
            isActiveCreator: !!ref.is_active_creator,
            hasSales,
            recentSale,
            activeUntilValid,
            newUserWithin30
        };

        const failingChecks = [];
        if (!checks.isActiveCreator) failingChecks.push('Creator account not marked active');
        if (!checks.hasSales) failingChecks.push('No completed sales');
        if (!checks.recentSale) failingChecks.push('No sale in last 30 days');
        if (!checks.activeUntilValid) failingChecks.push('Not within paid active period');
        if (!checks.newUserWithin30 && createdAtDate && (Date.now() - createdAtDate.getTime()) < 30 * 24 * 60 * 60 * 1000) {
            failingChecks.push('New user with no qualifying sale yet');
        }

        return {
            id: ref.id,
            name: ref.name || 'Creator',
            email: ref.email || null,
            referralCode: ref.referral_code || null,
            joinedAt: ref.created_at,
            activationDate: ref.last_sale_date || ref.created_at,
            lastSaleAt: ref.last_sale_date || ref.last_sale_at,
            activeUntil: ref.active_until,
            salesCount,
            salesTotal,
            isActive,
            status: isActive ? 'Active' : 'Inactive',
            checks,
            failingChecks,
            expectedCommissionRate: null
        };
    });
}

// ---- Helper: Process revenue split on subscription payment (REQ-08) ----
async function processRevenueSplit(subscriptionId, creatorId, totalAmount, transactionId) {
    const creatorAmount = totalAmount * 0.85;
    let referrerAmount = 0;
    let platformAmount = totalAmount * 0.15;
    let referrerId = null;
    let referrerTier = 'none';
    let referrerActive = false;
    let activeReferralCount = 0;

    // Find if creator was referred
    const creatorResult = await pool.query(
        `SELECT referred_by FROM users WHERE id = $1`, [creatorId]
    );
    referrerId = creatorResult.rows[0]?.referred_by || null;

    if (referrerId) {
        referrerActive = await isCreatorActive(referrerId);
        if (referrerActive) {
            activeReferralCount = await countActiveReferrals(referrerId);
            if (activeReferralCount >= 11) {
                referrerAmount = totalAmount * 0.15;
                platformAmount = 0;
                referrerTier = '15%';
            } else {
                referrerAmount = totalAmount * 0.12;
                platformAmount = totalAmount * 0.03;
                referrerTier = '12%';
            }
        } else {
            // Dormant referrer — platform gets the referrer share
            referrerAmount = 0;
            platformAmount = totalAmount * 0.15;
            referrerTier = 'dormant';
        }
    }

    // Log the split
    await pool.query(
        `INSERT INTO revenue_splits 
         (subscription_id, transaction_id, total_amount, creator_id, creator_amount, referrer_id, referrer_amount, platform_amount, referrer_tier, referrer_active, active_referral_count)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
        [subscriptionId, transactionId, totalAmount, creatorId, creatorAmount, referrerId, referrerAmount, platformAmount, referrerTier, referrerActive, activeReferralCount]
    );

    // Credit referrer's wallet if applicable
    if (referrerId && referrerAmount > 0) {
        await pool.query(
            `INSERT INTO transactions (creator_id, type, amount, status, transaction_id, description)
             VALUES ($1, 'referral_commission', $2, 'completed', $3, $4)`,
            [referrerId, referrerAmount, `RC-${transactionId}`, `Referral commission (${referrerTier}) from creator #${creatorId}`]
        );

        // Record referral fee deduction for the creator
        await pool.query(
            `INSERT INTO transactions (creator_id, type, amount, status, transaction_id, description)
             VALUES ($1, 'referral_fee', $2, 'completed', $3, $4)`,
            [creatorId, -referrerAmount, `RF-${transactionId}`, `Referral fee (${referrerTier}) for subscription #${subscriptionId}`]
        );
    }

    // Record platform fee deduction for the creator so they can see where the money went
    if (platformAmount > 0) {
        await pool.query(
            `INSERT INTO transactions (creator_id, type, amount, status, transaction_id, description)
             VALUES ($1, 'platform_fee', $2, 'completed', $3, $4)`,
            [creatorId, -platformAmount, `PF-${transactionId}`, `Platform fee (${Math.round((platformAmount / totalAmount) * 100)}%) for subscription #${subscriptionId}`]
        );
    }

    // Update creator's last_sale_at
    await pool.query(
        `UPDATE users SET last_sale_at = NOW(), is_active_creator = TRUE WHERE id = $1`,
        [creatorId]
    );

    // Update badge level right after a successful subscription sale
    await updateCreatorBadgeLevel(creatorId);

    return { creatorAmount, referrerAmount, platformAmount, referrerTier };
}

// ---- Helper: Update creator badge level with 90-day downgrade grace period ----
async function updateCreatorBadgeLevel(creatorId) {
    const creatorResult = await pool.query(
        `SELECT badge_level, badge_downgrade_start FROM users WHERE id = $1`,
        [creatorId]
    );
    if (creatorResult.rowCount === 0) return;

    const creator = creatorResult.rows[0];
    const subCountResult = await pool.query(
        `SELECT COUNT(*) as count FROM subscriptions
         WHERE creator_id = $1 AND end_date > CURRENT_DATE AND payment_status = 'completed'`,
        [creatorId]
    );
    const newLevel = calculateBadgeLevel(parseInt(subCountResult.rows[0].count, 10));

    if (newLevel < creator.badge_level) {
        if (!creator.badge_downgrade_start) {
            await pool.query(
                `UPDATE users SET badge_downgrade_start = CURRENT_DATE WHERE id = $1`,
                [creatorId]
            );
        } else {
            const daysBelow = Math.floor((Date.now() - new Date(creator.badge_downgrade_start).getTime()) / (1000 * 60 * 60 * 24));
            if (daysBelow >= 90) {
                await pool.query(
                    `UPDATE users SET badge_level = $1, badge_downgrade_start = NULL WHERE id = $2`,
                    [newLevel, creatorId]
                );
            }
        }
    } else {
        await pool.query(
            `UPDATE users SET badge_level = $1, badge_downgrade_start = NULL WHERE id = $2`,
            [newLevel, creatorId]
        );
    }
}

async function getCreatorBadgeData(creatorId) {
    const subscriberResult = await pool.query(
        `SELECT COUNT(*) AS count FROM subscriptions
         WHERE creator_id = $1 AND end_date > CURRENT_DATE AND payment_status = 'completed'`,
        [creatorId]
    );
    const activeSubscribers = parseInt(subscriberResult.rows[0].count, 10) || 0;

    const userResult = await pool.query(
        `SELECT badge_level, badge_downgrade_start FROM users WHERE id = $1`,
        [creatorId]
    );
    const storedLevel = parseInt(userResult.rows[0]?.badge_level || 0, 10);
    const calculatedLevel = calculateBadgeLevel(activeSubscribers);
    const effectiveLevel = Math.max(calculatedLevel, storedLevel);
    const badge = BADGE_INFO[effectiveLevel] || BADGE_INFO[0];

    return {
        activeSubscribers,
        calculatedLevel,
        storedLevel,
        effectiveLevel,
        badge: {
            level: effectiveLevel,
            name: badge.name,
            color: badge.color,
            monthlyCredits: badge.credits
        },
        badgeDowngradeStart: userResult.rows[0]?.badge_downgrade_start || null
    };
}

// ---- Helper: Calculate badge level (REQ-14) ----
function calculateBadgeLevel(activeSubscribers) {
    if (activeSubscribers >= 1000) return 5;
    if (activeSubscribers >= 200) return 4;
    if (activeSubscribers >= 50) return 3;
    if (activeSubscribers >= 20) return 2;
    if (activeSubscribers >= 10) return 1;
    return 0;
}

const BADGE_INFO = {
    0: {
        name: 'None',
        color: '',
        credits: 0,
        label: 'No badge',
        benefits: []
    },
    1: {
        name: 'Sungura',
        color: 'bronze',
        credits: 150,
        label: '10–19 subscribers',
        benefits: ['150 Boost Credits']
    },
    2: {
        name: 'Mamba',
        color: 'silver',
        credits: 450,
        label: '20–49 subscribers',
        benefits: ['450 Boost Credits']
    },
    3: {
        name: 'Chui',
        color: 'gold',
        credits: 2500,
        label: '50–199 subscribers',
        benefits: ['2,500 Boost Credits', 'Featured in Trending']
    },
    4: {
        name: 'Simba',
        color: 'platinum',
        credits: 5000,
        label: '200–999 subscribers',
        benefits: ['5,000 Boost Credits', 'Featured in Trending', 'Priority in Explore']
    },
    5: {
        name: 'Nyota',
        color: 'diamond',
        credits: 7000,
        label: '1,000+ subscribers',
        benefits: ['7,000 Boost Credits', 'Featured in Trending', 'Priority in Explore', 'Featured on Homepage'],
        style: 'iridescent'
    },
};

// ========== REQ-10: Referral Program Endpoints ==========

// Generate referral code
app.post("/api/referrals/generate", authenticateToken, async (req, res) => {
    try {
        const userId = req.user.id;
        
        // Check if already has a code
        const existing = await pool.query(
            `SELECT referral_code FROM users WHERE id = $1`, [userId]
        );
        if (existing.rows[0]?.referral_code) {
            return res.json({ referralCode: existing.rows[0].referral_code, link: `${process.env.FRONTEND_URL || 'https://mypaidpost.com'}/ref/${existing.rows[0].referral_code}` });
        }
        
        const user = await pool.query(`SELECT name FROM users WHERE id = $1`, [userId]);
        const code = generateReferralCode(userId, user.rows[0].name);
        
        await pool.query(
            `UPDATE users SET referral_code = $1 WHERE id = $2`,
            [code, userId]
        );
        
        res.json({ referralCode: code, link: `${process.env.FRONTEND_URL || 'https://mypaidpost.com'}/ref/${code}` });
    } catch (error) {
        console.error("Referral code generation error:", error);
        res.status(500).json({ error: "Failed to generate referral code" });
    }
});

// Get referral stats
app.get("/api/referrals/stats", authenticateToken, async (req, res) => {
    try {
        const userId = req.user.id;
        
        // Get referral code
        const userResult = await pool.query(
            `SELECT referral_code, is_active_creator FROM users WHERE id = $1`, [userId]
        );
        
        // Count total referrals
        const totalReferrals = await pool.query(
            `SELECT COUNT(*) as count FROM users WHERE referred_by = $1`, [userId]
        );
        
        const referralDetails = await getReferralDetails(userId);
        const activeCount = referralDetails.filter(r => r.isActive).length;
        
        // Total commission earned
        const commissions = await pool.query(
            `SELECT COALESCE(SUM(amount), 0) as total FROM transactions 
             WHERE creator_id = $1 AND type = 'referral_commission' AND status = 'completed'`,
            [userId]
        );
        
        // This month's commission
        const monthlyCommissions = await pool.query(
            `SELECT COALESCE(SUM(amount), 0) as total FROM transactions 
             WHERE creator_id = $1 AND type = 'referral_commission' AND status = 'completed'
             AND created_at >= date_trunc('month', NOW())`,
            [userId]
        );
        
        // Commission tier
        const tier = activeCount >= 11 ? '15%' : '12%';
        const tieredReferralDetails = referralDetails.map(ref => ({
            ...ref,
            expectedCommissionRate: tier
        }));
        
        res.json({
            referralCode: userResult.rows[0]?.referral_code || null,
            referralLink: userResult.rows[0]?.referral_code 
                ? `${process.env.FRONTEND_URL || 'https://mypaidpost.com'}/ref/${userResult.rows[0].referral_code}` 
                : null,
            isActive: userResult.rows[0]?.is_active_creator || false,
            totalReferrals: parseInt(totalReferrals.rows[0].count),
            activeReferrals: activeCount,
            currentTier: tier,
            totalCommissionEarned: parseFloat(commissions.rows[0].total),
            monthlyCommission: parseFloat(monthlyCommissions.rows[0].total),
            referrals: tieredReferralDetails
        });
    } catch (error) {
        console.error("Referral stats error:", error);
        res.status(500).json({ error: "Failed to fetch referral stats" });
    }
});

// Look up referrer by referral code
app.get("/api/referrals/lookup/:code", async (req, res) => {
    try {
        const { code } = req.params;
        const result = await pool.query(
            "SELECT name FROM users WHERE referral_code = $1",
            [code]
        );
        if (result.rowCount === 0) {
            return res.status(404).json({ error: "Invalid referral code" });
        }
        res.json({ name: result.rows[0].name });
    } catch (error) {
        console.error("Referral lookup error:", error);
        res.status(500).json({ error: "Failed to look up referral code" });
    }
});

// Public referral page data (no auth needed)
app.get("/api/referrals/info", async (req, res) => {
    res.json({
        tiers: [
            { minReferrals: 1, maxReferrals: 10, commission: '12%', platformFee: '3%' },
            { minReferrals: 11, maxReferrals: null, commission: '15%', platformFee: '0%' }
        ],
        earningsExamples: [
            { activeReferrals: 5, avgMonthly: 25000, yourCommission: 15000 },
            { activeReferrals: 10, avgMonthly: 30000, yourCommission: 45000 },
            { activeReferrals: 25, avgMonthly: 35000, yourCommission: 131250 }
        ],
        faqs: [
            { q: "How long do I earn commissions?", a: "Lifetime, as long as referred creator is active" },
            { q: "When do I get paid?", a: "Instantly into your MyPaidPost wallet; withdraw anytime" },
            { q: "What counts as an active referral?", a: "At least one sale from their content in the last 30 days" },
            { q: "Can I refer myself?", a: "No" },
            { q: "Minimum withdrawal?", a: "KSh 500" },
            { q: "Withdrawal charges?", a: "None from MyPaidPost; standard M-Pesa charges apply" }
        ]
    });
});

// Get referral leaderboard for current month
app.get("/api/referrals/leaderboard", async (req, res) => {
    try {
        const query = `
            SELECT 
                r.name, 
                COUNT(u.id) as referral_count
            FROM users r
            JOIN users u ON u.referred_by = r.id
            WHERE date_trunc('month', u.created_at) = date_trunc('month', CURRENT_DATE)
            GROUP BY r.id, r.name
            ORDER BY referral_count DESC
            LIMIT 20
        `;
        const result = await pool.query(query);
        
        // Format names
        const leaderboard = result.rows.map((row, index) => ({
            rank: index + 1,
            name: row.name || 'Anonymous Creator',
            count: parseInt(row.referral_count, 10)
        }));
        
        res.json(leaderboard);
    } catch (error) {
        console.error("Referral leaderboard error:", error);
        res.status(500).json({ error: "Failed to fetch referral leaderboard" });
    }
});

// ========== REQ-11: Credit System Endpoints ==========

const CREDIT_PACKAGES = [
    { id: 'starter', name: 'Starter', credits: 100, price: 1 },
    { id: 'value', name: 'Value', credits: 500, price: 999 },
    { id: 'growth', name: 'Growth', credits: 1200, price: 2199 },
    { id: 'pro', name: 'Pro', credits: 3000, price: 4999 }
];

async function deriveOnboardingState(userId) {
    const userResult = await pool.query(
        `SELECT email FROM users WHERE id = $1`,
        [userId]
    );
    if (userResult.rowCount === 0) return null;

    const creatorPageResult = await pool.query(
        `SELECT profile_image FROM creators_page WHERE user_id = $1`,
        [userId]
    );

    const postCountResult = await pool.query(
        `SELECT COUNT(*) AS count
         FROM posts
         WHERE user_id = $1
           AND visibility = 'public'
           AND is_draft = FALSE
           AND expires_at > NOW()
           AND status IN ('pending', 'approved')`,
        [userId]
    );

    const user = userResult.rows[0];
    const profile = creatorPageResult.rows[0] || {};
    const posts = parseInt(postCountResult.rows[0]?.count || 0, 10);

    const emailVerified = Boolean(user.email);
    const profilePhoto = Boolean(profile.profile_image && profile.profile_image.trim() !== '');
    const firstPost = posts > 0;
    const complete = emailVerified && profilePhoto && firstPost;

    return {
        emailVerified,
        profilePhoto,
        firstPost,
        complete
    };
}

async function grantFreeCreditsForOnboarding(userId, onboarding = null) {
    if (!onboarding) {
        onboarding = await deriveOnboardingState(userId);
    }
    if (!onboarding || !onboarding.complete) return false;

    const userResult = await pool.query(
        `SELECT free_credits_remaining, free_credits_expiry
         FROM users WHERE id = $1`,
        [userId]
    );
    if (userResult.rowCount === 0) return false;

    const user = userResult.rows[0];
    const alreadyGranted = user.free_credits_expiry && new Date(user.free_credits_expiry) > new Date();
    if (alreadyGranted || user.free_credits_remaining > 0) return false;

    const expiry = new Date(Date.now() + 45 * 24 * 60 * 60 * 1000);
    await pool.query(
        `UPDATE users SET free_credits_remaining = 400, free_credits_expiry = $1, free_credits_last_reset = CURRENT_DATE WHERE id = $2`,
        [expiry, userId]
    );
    await pool.query(
        `INSERT INTO credit_transactions (user_id, amount, type, description, expires_at)
         VALUES ($1, 400, 'free_credit_grant', 'Free onboarding credit grant', $2)`,
        [userId, expiry]
    );

    return true;
}

// Get credit balance and packages
app.get("/api/credits", authenticateToken, async (req, res) => {
    try {
        const userId = req.user.id;
        const onboarding = await deriveOnboardingState(userId);

        // Automatically grant onboarding free credits if the user now qualifies.
        await grantFreeCreditsForOnboarding(userId, onboarding);

        const user = await pool.query(
            `SELECT credits, free_credits_remaining, free_credits_expiry, free_credits_used_today
             FROM users WHERE id = $1`, [userId]
        );
        if (user.rowCount === 0) return res.status(404).json({ error: "User not found" });

        const u = user.rows[0];
        const freeCreditsActive = u.free_credits_expiry && new Date(u.free_credits_expiry) > new Date();

        const history = await pool.query(
            `SELECT amount, type, description, created_at FROM credit_transactions
             WHERE user_id = $1 ORDER BY created_at DESC LIMIT 20`, [userId]
        );

        res.json({
            credits: u.credits,
            freeCreditsRemaining: freeCreditsActive ? u.free_credits_remaining : 0,
            freeCreditsExpiry: freeCreditsActive ? u.free_credits_expiry : null,
            freeCreditsUsedToday: u.free_credits_used_today,
            dailyFreeCreditCap: 150,
            onboarding,
            packages: CREDIT_PACKAGES,
            history: history.rows
        });
    } catch (error) {
        console.error("Credits fetch error:", error);
        res.status(500).json({ error: "Failed to fetch credits" });
    }
});

// Update onboarding completion state and grant free credits when eligible
app.patch("/api/credits/onboarding", authenticateToken, async (req, res) => {
    try {
        const userId = req.user.id;
        const { emailVerified, profilePhoto, firstPost } = req.body;
        const updates = [];
        const params = [];

        if (emailVerified !== undefined) {
            updates.push(`onboarding_email_verified = $${params.length + 1}`);
            params.push(emailVerified);
        }
        if (profilePhoto !== undefined) {
            updates.push(`onboarding_profile_photo = $${params.length + 1}`);
            params.push(profilePhoto);
        }
        if (firstPost !== undefined) {
            updates.push(`onboarding_first_post = $${params.length + 1}`);
            params.push(firstPost);
        }

        if (!updates.length) {
            return res.status(400).json({ error: "No onboarding fields provided" });
        }

        params.push(userId);
        await pool.query(
            `UPDATE users SET ${updates.join(', ')} WHERE id = $${params.length}`,
            params
        );

        const freeCreditsGranted = await grantFreeCreditsForOnboarding(userId);
        res.json({ success: true, freeCreditsGranted });
    } catch (error) {
        console.error("Onboarding update error:", error);
        res.status(500).json({ error: "Failed to update onboarding state" });
    }
});

// Purchase credits (initiates M-Pesa STK push)
app.post("/api/credits/purchase", authenticateToken, async (req, res) => {
    try {
        const userId = req.user.id;
        const { packageId } = req.body;
        let phoneNumber = String(req.body.phoneNumber || '').trim();

        if (/^\+254\d{9}$/.test(phoneNumber)) {
            phoneNumber = phoneNumber.substring(1);
        } else if (/^0\d{9}$/.test(phoneNumber)) {
            phoneNumber = '254' + phoneNumber.substring(1);
        }
        
        const pkg = CREDIT_PACKAGES.find(p => p.id === packageId);
        if (!pkg) return res.status(400).json({ error: "Invalid package" });
        if (!phoneNumber || !/^254\d{9}$/.test(phoneNumber)) {
            return res.status(400).json({ error: "Invalid phone number" });
        }
        
        // Check for active promotions and calculate bonus
        let bonusCredits = 0;
        let bonusReason = '';
        
        // Weekend boost
        const day = new Date().getDay();
        const weekendPromo = await pool.query(`SELECT active, config FROM promotions WHERE type = 'weekend_boost'`);
        if (weekendPromo.rows[0]?.active && (day === 0 || day === 6)) {
            bonusCredits = pkg.credits; // double
            bonusReason = 'Weekend Boost: Double Credits';
        }
        
        // First-week flash sale
        const user = await pool.query(`SELECT created_at FROM users WHERE id = $1`, [userId]);
        const daysSinceSignup = (Date.now() - new Date(user.rows[0].created_at).getTime()) / (1000 * 60 * 60 * 24);
        if (daysSinceSignup <= 7) {
            const flashPromo = await pool.query(`SELECT active, config FROM promotions WHERE type = 'first_week_flash'`);
            if (flashPromo.rows[0]?.active) {
                const firstPurchase = await pool.query(
                    `SELECT 1 FROM credit_transactions WHERE user_id = $1 AND type = 'purchase' LIMIT 1`, [userId]
                );
                if (firstPurchase.rowCount === 0) {
                    const bonus = Math.floor(pkg.credits * (flashPromo.rows[0].config.bonus_percent / 100));
                    if (bonus > bonusCredits) {
                        bonusCredits = bonus;
                        bonusReason = 'First-Week Flash Sale';
                    }
                }
            }
        }
        
        // Monthly recharge
        const dayOfMonth = new Date().getDate();
        const monthlyPromo = await pool.query(`SELECT active, config FROM promotions WHERE type = 'monthly_recharge'`);
        if (monthlyPromo.rows[0]?.active && pkg.credits >= 1000 && dayOfMonth >= 1 && dayOfMonth <= 5) {
            const bonus = Math.floor(pkg.credits * 0.15);
            if (bonus > bonusCredits) {
                bonusCredits = bonus;
                bonusReason = 'Monthly Recharge Bonus';
            }
        }
        
        // Initiate M-Pesa STK Push
        const token = await getAccessToken();
        const timestamp = new Date().toISOString().replace(/[^0-9]/g, '').slice(0, -3);
        const password = Buffer.from(`${process.env.PAYBILL_NUMBER}${process.env.PASSKEY}${timestamp}`).toString('base64');
        
        const callbackUrl = process.env.MPESA_CREDIT_CALLBACK_URL || (
            process.env.MPESA_CALLBACK_URL
                ? `${process.env.MPESA_CALLBACK_URL.replace(/\/$/, '')}_credits`
                : null
        );
        if (!callbackUrl) {
            return res.status(500).json({ error: "Credit callback URL is not configured" });
        }

        const stkResponse = await axios.post(
            process.env.MPESA_ENV === 'production'
                ? 'https://api.safaricom.co.ke/mpesa/stkpush/v1/processrequest'
                : 'https://sandbox.safaricom.co.ke/mpesa/stkpush/v1/processrequest',
            {
                BusinessShortCode: process.env.PAYBILL_NUMBER,
                Password: password,
                Timestamp: timestamp,
                TransactionType: 'CustomerPayBillOnline',
                Amount: pkg.price,
                PartyA: phoneNumber,
                PartyB: process.env.PAYBILL_NUMBER,
                PhoneNumber: phoneNumber,
                CallBackURL: callbackUrl,
                AccountReference: `MPP_Credits_${userId}_${packageId}`,
                TransactionDesc: `MyPaidPost Credit Purchase: ${pkg.name}`
            },
            { headers: { Authorization: `Bearer ${token}` } }
        );
        
        // Store pending transaction
        await pool.query(
            `INSERT INTO transactions (creator_id, type, amount, status, transaction_id, description)
             VALUES ($1, 'credit_purchase', $2, 'pending', $3, $4)`,
            [userId, pkg.price, stkResponse.data.CheckoutRequestID, `${pkg.name} (${pkg.credits} credits${bonusCredits > 0 ? ` + ${bonusCredits} bonus` : ''})` ]
        );
        
        res.json({
            success: true,
            checkoutRequestId: stkResponse.data.CheckoutRequestID,
            package: pkg,
            bonusCredits,
            bonusReason,
            totalCredits: pkg.credits + bonusCredits
        });
    } catch (error) {
        console.error("Credit purchase error:", error);
        res.status(500).json({ error: "Failed to initiate credit purchase" });
    }
});

app.get("/api/credits/purchase/status", authenticateToken, async (req, res) => {
    try {
        const { checkoutRequestId } = req.query;
        if (!checkoutRequestId) {
            return res.status(400).json({ error: "Missing checkoutRequestId" });
        }

        const statusResult = await pool.query(
            `SELECT status, description FROM transactions WHERE transaction_id = $1 AND type = 'credit_purchase'`,
            [checkoutRequestId]
        );

        if (statusResult.rowCount === 0) {
            return res.status(404).json({ error: "Credit purchase not found" });
        }

        const { status, description } = statusResult.rows[0];
        res.json({ status, description });
    } catch (err) {
        console.error("Credit purchase status error:", err);
        res.status(500).json({ error: "Failed to retrieve purchase status" });
    }
});

async function processCreditPurchaseCallback(trans, ResultCode, transactionMpesaId, CheckoutRequestID) {
    const status = ResultCode === 0 ? 'completed' : 'failed';

    await pool.query(
        `UPDATE transactions SET status = $1, transaction_id = $2 WHERE id = $3`,
        [status, transactionMpesaId || CheckoutRequestID, trans.id]
    );

    if (status === 'completed') {
        const match = trans.description.match(/(\d+) credits/);
        const bonusMatch = trans.description.match(/\+ (\d+) bonus/);
        const baseCredits = match ? parseInt(match[1], 10) : 0;
        const bonusCredits = bonusMatch ? parseInt(bonusMatch[1], 10) : 0;
        const totalCredits = baseCredits + bonusCredits;

        await pool.query(
            `UPDATE users SET credits = credits + $1 WHERE id = $2`,
            [totalCredits, trans.creator_id]
        );

        const packageNameMatch = trans.description.match(/^(.+?)\s*\(/);
        const packageName = packageNameMatch ? packageNameMatch[1].trim() : null;

        await pool.query(
            `INSERT INTO credit_transactions (user_id, amount, type, description, package_name, expires_at)
             VALUES ($1, $2, 'purchase', $3, $4, NOW() + INTERVAL '90 days')`,
            [
                trans.creator_id,
                totalCredits,
                `Purchased ${baseCredits} credits${bonusCredits > 0 ? ` + ${bonusCredits} bonus` : ''}`,
                packageName
            ]
        );
    }
}

// Credit purchase callback (M-Pesa)
app.post("/api/mpesa/callback_credits", async (req, res) => {
    try {
        const stkCallback = req.body.Body?.stkCallback;
        if (!stkCallback) return res.status(400).json({ error: "Invalid callback" });
        
        const { ResultCode, CheckoutRequestID } = stkCallback;
        const transactionMpesaId = stkCallback.CallbackMetadata?.Item?.find(i => i.Name === 'MpesaReceiptNumber')?.Value;
        
        const transResult = await pool.query(
            `SELECT id, creator_id, description FROM transactions WHERE transaction_id = $1 AND type = 'credit_purchase' AND status = 'pending'`,
            [CheckoutRequestID]
        );
        if (transResult.rowCount === 0) return res.status(404).json({ error: "Transaction not found" });
        
        const trans = transResult.rows[0];
        await processCreditPurchaseCallback(trans, ResultCode, transactionMpesaId, CheckoutRequestID);
        res.sendStatus(200);
    } catch (error) {
        console.error("Credit callback error:", error);
        res.status(500).json({ error: "Failed to process callback" });
    }
});

// ========== REQ-12: Post Boosting Endpoints ==========

const BOOST_PACKAGES = [
    { id: 'mini', name: 'Mini Boost', credits: 30, duration_hours: 24, multiplier: 3, impressions: '800–2,000', bestFor: 'Quick tests' },
    { id: 'standard', name: 'Standard Boost', credits: 80, duration_hours: 72, multiplier: 6, impressions: '2,500–6,000', bestFor: 'Best value' },
    { id: 'power', name: 'Power Boost', credits: 200, duration_hours: 168, multiplier: 12, impressions: '8,000–18,000', bestFor: 'Strong growth' },
    { id: 'premium', name: 'Premium Boost', credits: 500, duration_hours: 168, multiplier: 25, impressions: '25,000–55,000', bestFor: 'Major launches' }
];

// Get boost packages
app.get("/api/boost/packages", (req, res) => {
    res.json({ packages: BOOST_PACKAGES });
});

// Extend an active post using one purchased credit
app.post("/api/posts/:postId/extend", authenticateToken, requireAccountType("creator"), async (req, res) => {
    const postId = Number.parseInt(req.params.postId, 10);
    if (!Number.isInteger(postId) || postId <= 0) {
        return res.status(400).json({ error: "Invalid post ID" });
    }

    let client;
    let transactionStarted = false;
    try {
        client = await pool.connect();
        await client.query("BEGIN");
        transactionStarted = true;
        const postResult = await client.query(
            `SELECT id, user_id, cohost_host_id, expires_at
             FROM posts
             WHERE id = $1
               AND ((is_copost = TRUE AND cohost_host_id = $2)
                    OR (is_copost = FALSE AND user_id = $2))
               AND is_draft = FALSE AND expires_at > NOW()
             FOR UPDATE`,
            [postId, req.user.id]
        );
        if (postResult.rowCount === 0) {
            await client.query("ROLLBACK");
            transactionStarted = false;
            return res.status(404).json({ error: "Active post not found for this creator" });
        }

        const debit = await client.query(
            `UPDATE users SET credits = credits - 1
             WHERE id = $1 AND credits >= 1
             RETURNING credits`,
            [req.user.id]
        );
        if (debit.rowCount === 0) {
            await client.query("ROLLBACK");
            transactionStarted = false;
            return res.status(400).json({ error: "One purchased credit is required to extend a post" });
        }

        const updated = await client.query(
            `UPDATE posts SET expires_at = GREATEST(expires_at, NOW()) + INTERVAL '1 day',
                              extended_days = extended_days + 1
             WHERE id = $1
             RETURNING expires_at, extended_days`,
            [postId]
        );
        await client.query(
            `INSERT INTO credit_transactions (user_id, amount, type, description)
             VALUES ($1, -1, 'post_extension', $2)`,
            [req.user.id, `Extended post #${postId} by one day`]
        );
        await client.query("COMMIT");
        transactionStarted = false;
        res.json({
            message: "Post extended by one day",
            expiresAt: updated.rows[0].expires_at,
            extendedDays: updated.rows[0].extended_days
        });
    } catch (error) {
        if (transactionStarted && client) await client.query("ROLLBACK").catch(() => {});
        console.error("Post extension error:", error);
        res.status(500).json({ error: "Failed to extend post" });
    } finally {
        if (client) client.release();
    }
});

app.post("/api/posts/:postId/boost", authenticateToken, async (req, res) => {
    try {
        const userId = req.user.id;
        const postId = parseInt(req.params.postId);
        const { packageId } = req.body;
        
        if (isNaN(postId)) return res.status(400).json({ error: "Invalid post ID" });
        
        const pkg = BOOST_PACKAGES.find(p => p.id === packageId);
        if (!pkg) return res.status(400).json({ error: "Invalid boost package" });
        
        // Check post ownership
        const post = await pool.query(
            `SELECT id, user_id, boost_expires_at FROM posts WHERE id = $1 AND user_id = $2`,
            [postId, userId]
        );
        if (post.rowCount === 0) return res.status(404).json({ error: "Post not found or not yours" });
        
        // Check if already boosted
        if (post.rows[0].boost_expires_at && new Date(post.rows[0].boost_expires_at) > new Date()) {
            return res.status(400).json({ error: "Post is already boosted. Wait for the current boost to expire." });
        }
        
        // Check quality requirements
        const postData = await pool.query(
            `SELECT type, caption, duration FROM posts WHERE id = $1`, [postId]
        );
        const p = postData.rows[0];
        if (p.type === 'article' && (!p.caption || p.caption.length < 800)) {
            return res.status(400).json({ error: "Written posts must be at least 800 characters to boost" });
        }
        // Video duration check would go here if we parse duration properly
        
        // Check credit balance (free credits first, then purchased)
        const user = await pool.query(
            `SELECT credits, free_credits_remaining, free_credits_expiry, free_credits_used_today FROM users WHERE id = $1`,
            [userId]
        );
        const u = user.rows[0];
        const freeCreditsActive = u.free_credits_expiry && new Date(u.free_credits_expiry) > new Date();
        let freeToUse = 0;
        let paidToUse = 0;
        
        if (freeCreditsActive && u.free_credits_remaining > 0) {
            const availableFreeToday = Math.max(0, 150 - u.free_credits_used_today);
            freeToUse = Math.min(pkg.credits, u.free_credits_remaining, availableFreeToday);
        }
        paidToUse = pkg.credits - freeToUse;
        
        if (paidToUse > u.credits) {
            return res.status(400).json({ error: `Insufficient credits. You need ${pkg.credits} credits but have ${u.credits + (freeCreditsActive ? u.free_credits_remaining : 0)} total.` });
        }
        
        // Deduct credits
        await pool.query("BEGIN");
        
        if (freeToUse > 0) {
            await pool.query(
                `UPDATE users SET free_credits_remaining = free_credits_remaining - $1, free_credits_used_today = free_credits_used_today + $1 WHERE id = $2`,
                [freeToUse, userId]
            );
        }
        if (paidToUse > 0) {
            await pool.query(
                `UPDATE users SET credits = credits - $1 WHERE id = $2`,
                [paidToUse, userId]
            );
        }
        
        // Activate boost
        const boostExpiry = new Date(Date.now() + pkg.duration_hours * 60 * 60 * 1000);
        await pool.query(
            `UPDATE posts SET boost_package = $1, boost_expires_at = $2, boost_multiplier = $3, boost_impressions = 0 WHERE id = $4`,
            [pkg.name, boostExpiry.toISOString(), pkg.multiplier, postId]
        );
        
        // Log credit transaction
        await pool.query(
            `INSERT INTO credit_transactions (user_id, amount, type, description)
             VALUES ($1, $2, 'boost', $3)`,
            [userId, -pkg.credits, `${pkg.name} on post #${postId}`]
        );
        
        await pool.query("COMMIT");
        
        res.json({
            message: "Post boosted successfully!",
            boost: {
                package: pkg.name,
                expiresAt: boostExpiry,
                multiplier: pkg.multiplier,
                creditsUsed: pkg.credits
            }
        });
    } catch (error) {
        await pool.query("ROLLBACK");
        console.error("Boost error:", error);
        res.status(500).json({ error: "Failed to boost post" });
    }
});

// Get boost analytics for a post
app.get("/api/posts/:postId/boost-stats", authenticateToken, async (req, res) => {
    try {
        const postId = parseInt(req.params.postId);
        const userId = req.user.id;
        
        const result = await pool.query(
            `SELECT boost_package, boost_expires_at, boost_multiplier, boost_impressions, views
             FROM posts WHERE id = $1 AND user_id = $2`,
            [postId, userId]
        );
        if (result.rowCount === 0) return res.status(404).json({ error: "Post not found" });
        
        const post = result.rows[0];
        const isActive = post.boost_expires_at && new Date(post.boost_expires_at) > new Date();
        
        res.json({
            boostActive: isActive,
            package: post.boost_package,
            expiresAt: post.boost_expires_at,
            multiplier: post.boost_multiplier,
            impressions: post.boost_impressions || 0,
            views: post.views || 0
        });
    } catch (error) {
        console.error("Boost stats error:", error);
        res.status(500).json({ error: "Failed to fetch boost stats" });
    }
});

// ========== REQ-14: Badge System Endpoints ==========

// Get badge info for a creator
app.get("/api/creators/:creatorId/badge", async (req, res) => {
    try {
        const creatorId = parseInt(req.params.creatorId);
        if (isNaN(creatorId)) return res.status(400).json({ error: "Invalid creator ID" });
        const badgeData = await getCreatorBadgeData(creatorId);
        res.json({
            subscriberCount: badgeData.activeSubscribers,
            calculatedLevel: badgeData.calculatedLevel,
            storedLevel: badgeData.storedLevel,
            effectiveLevel: badgeData.effectiveLevel,
            badge: badgeData.badge,
            badgeDowngradeStart: badgeData.badgeDowngradeStart,
            allBadges: Object.entries(BADGE_INFO).filter(([k]) => k !== '0').map(([k, v]) => ({
                level: parseInt(k, 10),
                ...v,
                subscribers: v.label || (k === '1' ? '10-19' : k === '2' ? '20-49' : k === '3' ? '50-199' : k === '4' ? '200-999' : '1,000+'),
                current: parseInt(k, 10) === badgeData.effectiveLevel
            }))
        });
    } catch (error) {
        console.error("Badge fetch error:", error);
        res.status(500).json({ error: "Failed to fetch badge info" });
    }
});

// ========== REQ-16: Reactivation Endpoints ==========

// Check dormancy status
app.get("/api/account/status", authenticateToken, async (req, res) => {
    try {
        const userId = req.user.id;
        const user = await pool.query(
            `SELECT is_active_creator, last_sale_at, active_until, created_at, referred_by FROM users WHERE id = $1`,
            [userId]
        );
        if (user.rowCount === 0) return res.status(404).json({ error: "User not found" });
        
        const u = user.rows[0];
        const isActive = await isCreatorActive(userId);
        
        let daysSinceLastSale = null;
        if (u.last_sale_at) {
            daysSinceLastSale = Math.floor((Date.now() - new Date(u.last_sale_at).getTime()) / (1000 * 60 * 60 * 24));
        }
        
        // Calculate potential commission loss
        let potentialLoss = 0;
        if (u.referred_by) {
            const recentCommissions = await pool.query(
                `SELECT COALESCE(SUM(referrer_amount), 0) as total FROM revenue_splits 
                 WHERE referrer_id = $1 AND created_at >= NOW() - INTERVAL '30 days'`,
                [userId]
            );
            potentialLoss = parseFloat(recentCommissions.rows[0].total);
        }
        
        // Check referral earnings this user generates for THEIR referrer
        const totalReferralEarnings = await pool.query(
            `SELECT COALESCE(SUM(amount), 0) as total FROM transactions 
             WHERE creator_id = $1 AND type = 'referral_commission' AND status = 'completed'`,
            [userId]
        );
        
        res.json({
            isActive,
            isDormant: !isActive,
            lastSaleAt: u.last_sale_at,
            daysSinceLastSale,
            activeUntil: u.active_until,
            daysUntilDormant: daysSinceLastSale !== null ? Math.max(0, 30 - daysSinceLastSale) : null,
            reactivationOptions: !isActive ? [
                { method: 'sale', description: 'Make at least one sale on your own content' },
                { method: 'subscribe', description: 'Subscribe to at least one other creator' },
                { method: 'fee', description: 'Pay KSh 199 reactivation fee (active for 60 days)', price: 199 }
            ] : null,
            potentialCommissionLoss: potentialLoss,
            totalReferralEarnings: parseFloat(totalReferralEarnings.rows[0].total)
        });
    } catch (error) {
        console.error("Account status error:", error);
        res.status(500).json({ error: "Failed to fetch account status" });
    }
});

// Reactivate via KSh 199 fee (REQ-16)
app.post("/api/account/reactivate", authenticateToken, async (req, res) => {
    try {
        const userId = req.user.id;
        const { phoneNumber, paymentMethod } = req.body;
        
        // Check if already active
        const isActive = await isCreatorActive(userId);
        if (isActive) {
            return res.status(400).json({ error: "Your account is already active" });
        }
        
        if (paymentMethod === 'wallet') {
            // Check wallet balance
            const balanceResult = await pool.query(
                `SELECT COALESCE(SUM(CASE WHEN type IN ('subscription', 'referral_commission') AND status = 'completed' THEN amount ELSE 0 END), 0) AS balance
                 FROM transactions
                 WHERE creator_id = $1`,
                [userId]
            );
            const balance = parseFloat(balanceResult.rows[0].balance) || 0;
            if (balance < 199) {
                return res.status(400).json({ error: "Insufficient wallet balance" });
            }

            const activeUntil = new Date(Date.now() + 60 * 24 * 60 * 60 * 1000);
            await pool.query(
                `UPDATE users SET is_active_creator = TRUE, active_until = $1 WHERE id = $2`,
                [activeUntil, userId]
            );
            await pool.query(
                `INSERT INTO transactions (creator_id, type, amount, status, description) VALUES ($1, 'reactivation_fee', -199, 'completed', 'Reactivation fee')`,
                [userId]
            );

            return res.json({ message: "Account reactivated!", activeUntil });
        }
        
        // M-Pesa payment
        if (!phoneNumber || !/^254\d{9}$/.test(phoneNumber)) {
            return res.status(400).json({ error: "Invalid phone number" });
        }
        
        const token = await getAccessToken();
        const timestamp = new Date().toISOString().replace(/[^0-9]/g, '').slice(0, -3);
        const password = Buffer.from(`${process.env.PAYBILL_NUMBER}${process.env.PASSKEY}${timestamp}`).toString('base64');
        
        const stkResponse = await axios.post(
            process.env.MPESA_ENV === 'production'
                ? 'https://api.safaricom.co.ke/mpesa/stkpush/v1/processrequest'
                : 'https://sandbox.safaricom.co.ke/mpesa/stkpush/v1/processrequest',
            {
                BusinessShortCode: process.env.PAYBILL_NUMBER,
                Password: password,
                Timestamp: timestamp,
                TransactionType: 'CustomerPayBillOnline',
                Amount: 199,
                PartyA: phoneNumber,
                PartyB: process.env.PAYBILL_NUMBER,
                PhoneNumber: phoneNumber,
                CallBackURL: `${process.env.MPESA_CALLBACK_URL}_reactivation`,
                AccountReference: `MPP_Reactivation_${userId}`,
                TransactionDesc: 'MyPaidPost Account Reactivation'
            },
            { headers: { Authorization: `Bearer ${token}` } }
        );
        
        await pool.query(
            `INSERT INTO transactions (creator_id, type, amount, status, transaction_id, description)
             VALUES ($1, 'reactivation_fee', 199, 'pending', $2, 'Account reactivation fee - 60 days active')`,
            [userId, stkResponse.data.CheckoutRequestID]
        );
        
        res.json({ success: true, checkoutRequestId: stkResponse.data.CheckoutRequestID });
    } catch (error) {
        console.error("Reactivation error:", error);
        res.status(500).json({ error: "Failed to initiate reactivation" });
    }
});

// Reactivation M-Pesa callback
app.post("/api/mpesa/callback_reactivation", async (req, res) => {
    try {
        const stkCallback = req.body.Body?.stkCallback;
        if (!stkCallback) return res.status(400).json({ error: "Invalid callback" });
        
        const { ResultCode, CheckoutRequestID } = stkCallback;
        const transResult = await pool.query(
            `SELECT id, creator_id FROM transactions WHERE transaction_id = $1 AND type = 'reactivation_fee' AND status = 'pending'`,
            [CheckoutRequestID]
        );
        if (transResult.rowCount === 0) return res.status(404).json({ error: "Transaction not found" });
        
        const status = ResultCode === 0 ? 'completed' : 'failed';
        await pool.query(`UPDATE transactions SET status = $1 WHERE id = $2`, [status, transResult.rows[0].id]);
        
        if (status === 'completed') {
            const activeUntil = new Date(Date.now() + 60 * 24 * 60 * 60 * 1000);
            await pool.query(
                `UPDATE users SET is_active_creator = TRUE, active_until = $1 WHERE id = $2`,
                [activeUntil, transResult.rows[0].creator_id]
            );
        }
        
        res.sendStatus(200);
    } catch (error) {
        console.error("Reactivation callback error:", error);
        res.status(500).json({ error: "Failed to process callback" });
    }
});

// ========== REQ-17: Admin Retention Metrics ==========

app.get("/api/admin/retention", authenticateToken, async (req, res) => {
    try {
        // Verify admin
        const userResult = await pool.query(
            `SELECT role FROM users WHERE id = $1`, [req.user.id]
        );
        if (userResult.rows[0]?.role !== 'admin') {
            return res.status(403).json({ error: "Admin access required" });
        }
        
        // Overall stats
        const totalCreators = await pool.query(`SELECT COUNT(*) as count FROM users WHERE is_creator = TRUE`);
        const activeCreators = await pool.query(
            `SELECT COUNT(*) as count FROM users WHERE is_creator = TRUE AND is_active_creator = TRUE`
        );
        
        // Cohort retention
        const cohorts = await pool.query(`
            SELECT 
                date_trunc('month', created_at) as cohort_month,
                COUNT(*) as total_registered,
                COUNT(*) FILTER (WHERE last_sale_at >= NOW() - INTERVAL '30 days' OR active_until > NOW() OR created_at >= NOW() - INTERVAL '30 days') as active_now,
                COUNT(*) FILTER (WHERE last_sale_at >= created_at + INTERVAL '30 days' OR active_until > created_at + INTERVAL '30 days') as retained_30d,
                COUNT(*) FILTER (WHERE last_sale_at >= created_at + INTERVAL '90 days' OR active_until > created_at + INTERVAL '90 days') as retained_90d
            FROM users
            WHERE is_creator = TRUE AND created_at IS NOT NULL
            GROUP BY date_trunc('month', created_at)
            ORDER BY cohort_month DESC
            LIMIT 12
        `);
        
        // Monthly churn
        const churnData = await pool.query(`
            SELECT 
                COUNT(*) FILTER (WHERE is_active_creator = FALSE AND last_sale_at < NOW() - INTERVAL '30 days') as churned,
                COUNT(*) as total
            FROM users WHERE is_creator = TRUE
        `);
        const churnRate = churnData.rows[0].total > 0 
            ? ((parseInt(churnData.rows[0].churned) / parseInt(churnData.rows[0].total)) * 100).toFixed(1) 
            : 0;
        
        res.json({
            summary: {
                totalCreators: parseInt(totalCreators.rows[0].count),
                activeCreators: parseInt(activeCreators.rows[0].count),
                monthlyChurnRate: parseFloat(churnRate),
                targets: { retention30d: 75, retention90d: 60, maxChurn: 8 }
            },
            cohorts: cohorts.rows.map(c => ({
                month: c.cohort_month,
                totalRegistered: parseInt(c.total_registered),
                activeNow: parseInt(c.active_now),
                retained30d: parseInt(c.retained_30d),
                retained90d: parseInt(c.retained_90d),
                retention30dPct: c.total_registered > 0 ? ((c.retained_30d / c.total_registered) * 100).toFixed(1) : 0,
                retention90dPct: c.total_registered > 0 ? ((c.retained_90d / c.total_registered) * 100).toFixed(1) : 0
            }))
        });
    } catch (error) {
        console.error("Retention metrics error:", error);
        res.status(500).json({ error: "Failed to fetch retention metrics" });
    }
});

// Admin retention CSV export
app.get("/api/admin/retention/export", authenticateToken, async (req, res) => {
    try {
        const userResult = await pool.query(`SELECT role FROM users WHERE id = $1`, [req.user.id]);
        if (userResult.rows[0]?.role !== 'admin') {
            return res.status(403).json({ error: "Admin access required" });
        }
        
        const cohorts = await pool.query(`
            SELECT 
                date_trunc('month', created_at) as cohort_month,
                COUNT(*) as total_registered,
                COUNT(*) FILTER (WHERE is_active_creator = TRUE) as currently_active,
                COUNT(*) FILTER (WHERE last_sale_at >= created_at + INTERVAL '30 days') as retained_30d,
                COUNT(*) FILTER (WHERE last_sale_at >= created_at + INTERVAL '60 days') as retained_60d,
                COUNT(*) FILTER (WHERE last_sale_at >= created_at + INTERVAL '90 days') as retained_90d,
                COUNT(*) FILTER (WHERE last_sale_at >= created_at + INTERVAL '180 days') as retained_180d,
                COUNT(*) FILTER (WHERE last_sale_at >= created_at + INTERVAL '365 days') as retained_365d
            FROM users WHERE is_creator = TRUE AND created_at IS NOT NULL
            GROUP BY date_trunc('month', created_at) ORDER BY cohort_month DESC
        `);
        
        const headers = ['Cohort Month', 'Total Registered', 'Currently Active', '30d Retention', '60d Retention', '90d Retention', '180d Retention', '365d Retention'];
        const rows = cohorts.rows.map(c => [
            new Date(c.cohort_month).toISOString().slice(0, 7),
            c.total_registered, c.currently_active, c.retained_30d, c.retained_60d, c.retained_90d, c.retained_180d, c.retained_365d
        ]);
        const csv = [headers.join(','), ...rows.map(r => r.join(','))].join('\n');
        
        res.setHeader('Content-Type', 'text/csv');
        res.setHeader('Content-Disposition', `attachment; filename="retention-${Date.now()}.csv"`);
        res.send(csv);
    } catch (error) {
        console.error("Retention export error:", error);
        res.status(500).json({ error: "Failed to export retention data" });
    }
});

// ========== REQ-13: Admin Promotions Management ==========

app.get("/api/admin/promotions", authenticateToken, async (req, res) => {
    try {
        const userResult = await pool.query(`SELECT role FROM users WHERE id = $1`, [req.user.id]);
        if (!['admin', 'moderator'].includes(userResult.rows[0]?.role)) {
            return res.status(403).json({ error: "Admin access required" });
        }
        const result = await pool.query(`SELECT * FROM promotions ORDER BY id`);
        res.json({ promotions: result.rows });
    } catch (error) {
        console.error("Promotions fetch error:", error);
        res.status(500).json({ error: "Failed to fetch promotions" });
    }
});

app.patch("/api/admin/promotions/:id", authenticateToken, async (req, res) => {
    try {
        const userResult = await pool.query(`SELECT role FROM users WHERE id = $1`, [req.user.id]);
        if (userResult.rows[0]?.role !== 'admin') {
            return res.status(403).json({ error: "Admin access required" });
        }
        const { active, config } = req.body;
        const updates = [];
        const params = [];
        if (typeof active === 'boolean') {
            params.push(active);
            updates.push(`active = $${params.length}`);
        }
        if (config) {
            params.push(JSON.stringify(config));
            updates.push(`config = $${params.length}`);
        }
        if (updates.length === 0) return res.status(400).json({ error: "No updates" });
        
        params.push(req.params.id);
        updates.push(`updated_at = NOW()`);
        
        const result = await pool.query(
            `UPDATE promotions SET ${updates.join(', ')} WHERE id = $${params.length} RETURNING *`,
            params
        );
        if (result.rowCount === 0) return res.status(404).json({ error: "Promotion not found" });
        
        res.json({ message: "Promotion updated", promotion: result.rows[0] });
    } catch (error) {
        console.error("Promotion update error:", error);
        res.status(500).json({ error: "Failed to update promotion" });
    }
});

// ========== Admin Accounts ==========

function parseAccountId(value) {
    const text = String(value);
    if (!/^\d+$/.test(text)) return null;
    const id = Number.parseInt(text, 10);
    return Number.isInteger(id) && id > 0 ? id : null;
}

function parseBoundedInt(value, fallback, min, max) {
    if (value === undefined || value === null || value === "") return fallback;
    const text = String(value);
    if (!/^\d+$/.test(text)) return null;
    const parsed = Number.parseInt(text, 10);
    return parsed >= min && parsed <= max ? parsed : null;
}

function isValidDateOnly(value) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
    const parsed = new Date(`${value}T00:00:00.000Z`);
    return !Number.isNaN(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
}

function escapeLikeValue(value) {
    return value.replace(/[\\%_]/g, "\\$&");
}

function getRequestId(req) {
    const requested = String(req.get("x-request-id") || "").trim().slice(0, 100);
    return requested || crypto.randomUUID();
}

function mapAccountSummary(row) {
    return {
        id: row.id,
        name: row.name,
        email: row.email,
        username: row.username || null,
        role: row.role || "user",
        accountType: row.account_type || "creator",
        isCreator: !!row.is_creator,
        isActiveCreator: !!row.is_active_creator,
        accountStatus: row.account_status || "active",
        accountStatusReason: row.account_status_reason || null,
        accountStatusUpdatedAt: row.account_status_updated_at || null,
        createdAt: row.created_at || null,
        lastActivityAt: row.last_activity_at || row.created_at || null,
        credits: row.credits === null || row.credits === undefined ? 0 : row.credits,
        badgeLevel: row.badge_level === null || row.badge_level === undefined ? 0 : row.badge_level,
        activeUntil: row.active_until || null,
        profileImage: row.profile_image || null,
        companyName: row.company_name || null
    };
}

app.get("/api/admin/me", authenticateToken, async (req, res) => {
    try {
        const result = await pool.query(
            "SELECT id, name, email, role FROM users WHERE id = $1",
            [req.user.id]
        );
        if (result.rowCount === 0) {
            return res.status(401).json({ error: "Account not found" });
        }

        const user = result.rows[0];
        const permissions = permissionsForRole(user.role);
        if (permissions.length === 0) {
            return res.status(403).json({ error: "Staff access required", code: "PERMISSION_DENIED" });
        }

        res.json({
            user: {
                id: user.id,
                name: user.name,
                email: user.email,
                role: user.role
            },
            permissions
        });
    } catch (error) {
        console.error("Admin session error:", error);
        res.status(500).json({ error: "Failed to load admin session" });
    }
});

const OVERVIEW_PERIOD_DAYS = Object.freeze([7, 30, 90]);

async function queryOverviewAccounts(days) {
    const result = await pool.query(`
        WITH account_activity AS (
            SELECT
                u.id,
                u.created_at,
                u.account_status,
                CASE
                    WHEN COALESCE(u.account_type, 'creator') = 'business' THEN 'business'
                    WHEN u.is_creator THEN 'creator'
                    ELSE 'member'
                END AS account_kind,
                GREATEST(
                    u.created_at,
                    COALESCE((SELECT MAX(p.created_at) FROM posts p WHERE p.user_id = u.id), u.created_at),
                    COALESCE((SELECT MAX(t.created_at) FROM transactions t WHERE t.creator_id = u.id), u.created_at),
                    COALESCE((SELECT MAX(m.created_at) FROM messages m WHERE m.sender_id = u.id), u.created_at)
                ) AS last_activity_at
            FROM users u
        )
        SELECT
            COUNT(*)::int AS total,
            COUNT(*) FILTER (WHERE account_status = 'active')::int AS active,
            COUNT(*) FILTER (WHERE account_status = 'suspended')::int AS suspended,
            COUNT(*) FILTER (WHERE account_status = 'closed')::int AS closed,
            COUNT(*) FILTER (WHERE account_kind = 'creator')::int AS creators,
            COUNT(*) FILTER (WHERE account_kind = 'business')::int AS businesses,
            COUNT(*) FILTER (WHERE account_kind = 'member')::int AS members,
            COUNT(*) FILTER (WHERE created_at >= NOW() - ($1::int * INTERVAL '1 day'))::int AS new_in_period,
            COUNT(*) FILTER (WHERE last_activity_at >= NOW() - ($1::int * INTERVAL '1 day'))::int AS active_in_period,
            MAX(created_at) AS latest_created_at,
            MAX(last_activity_at) AS latest_activity_at
        FROM account_activity
    `, [days]);

    const row = result.rows[0] || {};
    return {
        total: Number(row.total) || 0,
        active: Number(row.active) || 0,
        suspended: Number(row.suspended) || 0,
        closed: Number(row.closed) || 0,
        creators: Number(row.creators) || 0,
        businesses: Number(row.businesses) || 0,
        members: Number(row.members) || 0,
        newInPeriod: Number(row.new_in_period) || 0,
        activeInPeriod: Number(row.active_in_period) || 0,
        freshness: {
            latestCreatedAt: row.latest_created_at || null,
            latestActivityAt: row.latest_activity_at || null
        }
    };
}

async function queryOverviewModeration(days) {
    const [countsResult, resolutionResult] = await Promise.all([
        pool.query(`
            SELECT
                COUNT(*) FILTER (WHERE status = 'pending')::int AS pending_posts,
                COUNT(*) FILTER (WHERE status = 'flagged')::int AS flagged_posts,
                COUNT(*) FILTER (WHERE status = 'restricted')::int AS restricted_posts,
                COUNT(*) FILTER (WHERE status = 'approved')::int AS approved_posts,
                (SELECT COUNT(*)::int FROM reports WHERE status = 'pending') AS open_reports,
                (SELECT COUNT(DISTINCT post_id)::int FROM reports WHERE status = 'pending') AS posts_with_open_reports,
                (SELECT COUNT(*)::int FROM reports
                    WHERE timestamp >= NOW() - ($1::int * INTERVAL '1 day')) AS reports_in_period,
                (SELECT MAX(timestamp) FROM reports) AS latest_report_at
            FROM posts
        `, [days]),
        pool.query(`
            WITH first_reports AS (
                SELECT post_id, MIN(timestamp) AS first_report_at
                FROM reports
                GROUP BY post_id
            ), resolutions AS (
                SELECT target_id AS post_id, MIN(created_at) AS resolved_at
                FROM admin_audit_log
                WHERE action = 'moderation.post.status'
                  AND after_state->>'status' IN ('approved', 'restricted')
                GROUP BY target_id
            )
            SELECT
                COUNT(*) FILTER (
                    WHERE r.resolved_at >= NOW() - ($1::int * INTERVAL '1 day')
                )::int AS resolved_posts_in_period,
                ROUND(
                    (
                        PERCENTILE_CONT(0.5) WITHIN GROUP (
                            ORDER BY EXTRACT(EPOCH FROM (r.resolved_at - f.first_report_at)) / 3600.0
                        )
                    )::numeric,
                    1
                )::float AS median_resolution_hours
            FROM resolutions r
            JOIN first_reports f ON f.post_id = r.post_id
            WHERE r.resolved_at >= f.first_report_at
              AND r.resolved_at >= NOW() - ($1::int * INTERVAL '1 day')
        `, [days])
    ]);

    const counts = countsResult.rows[0] || {};
    const resolution = resolutionResult.rows[0] || {};
    return {
        pendingPosts: Number(counts.pending_posts) || 0,
        flaggedPosts: Number(counts.flagged_posts) || 0,
        restrictedPosts: Number(counts.restricted_posts) || 0,
        approvedPosts: Number(counts.approved_posts) || 0,
        openReports: Number(counts.open_reports) || 0,
        postsWithOpenReports: Number(counts.posts_with_open_reports) || 0,
        reportsInPeriod: Number(counts.reports_in_period) || 0,
        resolvedPostsInPeriod: Number(resolution.resolved_posts_in_period) || 0,
        medianResolutionHours: resolution.median_resolution_hours === null
            ? null
            : Number(resolution.median_resolution_hours),
        freshness: {
            latestReportAt: counts.latest_report_at || null,
            latestDecisionAt: null
        }
    };
}

async function queryOverviewPosts(days) {
    const result = await pool.query(`
        SELECT
            COUNT(*)::int AS total,
            COUNT(*) FILTER (WHERE is_draft)::int AS drafts,
            COUNT(*) FILTER (WHERE NOT is_draft AND expires_at <= NOW())::int AS expired,
            COUNT(*) FILTER (WHERE NOT is_draft AND expires_at > NOW() AND scheduled_at > NOW())::int AS scheduled,
            COUNT(*) FILTER (
                WHERE NOT is_draft
                  AND expires_at > NOW()
                  AND (scheduled_at IS NULL OR scheduled_at <= NOW())
            )::int AS active,
            COUNT(*) FILTER (WHERE created_at >= NOW() - ($1::int * INTERVAL '1 day'))::int AS new_in_period,
            MAX(created_at) AS latest_created_at
        FROM posts
    `, [days]);

    const row = result.rows[0] || {};
    return {
        total: Number(row.total) || 0,
        drafts: Number(row.drafts) || 0,
        expired: Number(row.expired) || 0,
        scheduled: Number(row.scheduled) || 0,
        active: Number(row.active) || 0,
        newInPeriod: Number(row.new_in_period) || 0,
        freshness: {
            latestCreatedAt: row.latest_created_at || null
        }
    };
}

async function queryOverviewFinance(days) {
    const to = financeToday();
    const from = financeDaysAgo(days - 1);
    const [totals, escrow, latest] = await Promise.all([
        queryFinancePeriodTotals(from, to),
        queryFinanceEscrowPosition(),
        pool.query("SELECT MAX(created_at) AS latest_transaction_at FROM transactions")
    ]);

    return {
        period: { from, to, days },
        currency: FINANCE_CURRENCY,
        receipts: {
            value: totals.external_receipts,
            count: Number(totals.external_receipt_count) || 0
        },
        payouts: {
            settled: totals.payouts_settled,
            pending: totals.payouts_pending,
            failed: totals.payouts_failed,
            completedCount: Number(totals.completed_payout_count) || 0,
            pendingCount: Number(totals.pending_payout_count) || 0,
            failedCount: Number(totals.failed_payout_count) || 0,
            staleValue: totals.stale_pending_payout_value,
            staleCount: Number(totals.stale_pending_payout_count) || 0
        },
        escrow: {
            held: escrow.held,
            heldCount: Number(escrow.held_count) || 0
        },
        transactionCount: Number(totals.transaction_count) || 0,
        freshness: {
            latestTransactionAt: latest.rows[0] ? latest.rows[0].latest_transaction_at : null
        }
    };
}

async function queryOverviewRecentAudit(limit) {
    const result = await pool.query(`
        SELECT
            a.id, a.action, a.target_type, a.target_id, a.reason, a.request_id,
            to_char(a.created_at, 'YYYY-MM-DD"T"HH24:MI:SS') AS created_at,
            u.name AS actor_name
        FROM admin_audit_log a
        LEFT JOIN users u ON u.id = a.actor_id
        ORDER BY a.created_at DESC, a.id DESC
        LIMIT $1
    `, [limit]);

    return {
        items: result.rows.map((row) => ({
            id: row.id,
            action: row.action,
            targetType: row.target_type,
            targetId: row.target_id,
            reason: row.reason || null,
            requestId: row.request_id || null,
            createdAt: row.created_at || null,
            actorName: row.actor_name || null
        })),
        latestAt: result.rows[0] ? result.rows[0].created_at : null
    };
}

app.get("/api/admin/overview", authenticateToken, requireAnyPermission(ALL_ADMIN_PERMISSIONS), async (req, res) => {
    const days = parseBoundedInt(req.query.days, 30, 1, 365);
    if (days === null || !OVERVIEW_PERIOD_DAYS.includes(days)) {
        return res.status(400).json({ error: "Period must be 7, 30, or 90 days" });
    }

    const permissions = req.staff.permissions;
    const include = (permission) => permissions.includes(permission);

    try {
        const [accounts, moderation, posts, finance, recentActivity] = await Promise.all([
            include("accounts.read") ? queryOverviewAccounts(days) : null,
            include("moderation.read") ? queryOverviewModeration(days) : null,
            include("posts.read") ? queryOverviewPosts(days) : null,
            include("finance.read") ? queryOverviewFinance(days) : null,
            include("staff.manage") ? queryOverviewRecentAudit(6) : null
        ]);

        if (moderation && !moderation.freshness.latestDecisionAt) {
            const latestDecision = await pool.query(
                `SELECT to_char(MAX(created_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS latest_decision_at
                 FROM admin_audit_log
                 WHERE action = 'moderation.post.status'`
            );
            moderation.freshness.latestDecisionAt = latestDecision.rows[0]
                ? latestDecision.rows[0].latest_decision_at
                : null;
        }

        res.json({
            generatedAt: new Date().toISOString(),
            period: {
                days,
                from: new Date(Date.now() - days * 86400000).toISOString(),
                to: new Date().toISOString()
            },
            accounts,
            moderation,
            posts,
            finance,
            recentActivity,
            definitions: {
                accounts: {
                    activeAccess: "Accounts whose access status is active.",
                    activeInPeriod: "Accounts created or with a post, transaction, or message in the selected period."
                },
                moderation: {
                    openReports: "Reports with status pending.",
                    medianResolutionHours: "Median hours from a post's first report to its first approved or restricted moderation decision in the selected period."
                },
                posts: {
                    lifecycle: "Draft, expired, scheduled, and active counts are mutually exclusive. Drafts take precedence, then expired, then scheduled, then active."
                },
                finance: {
                    receipts: "Completed positive subscription, credit-purchase, and reactivation transaction rows in the selected period.",
                    payouts: "Payout transaction rows by status in the selected period. Provider settlement is not independently verified."
                }
            }
        });
    } catch (error) {
        console.error("Admin overview error:", error);
        res.status(500).json({ error: "Failed to load admin overview" });
    }
});

app.get("/api/admin/audit", authenticateToken, requirePermission("staff.manage"), async (req, res) => {
    const q = typeof req.query.q === "string" ? req.query.q.trim().slice(0, 120) : "";
    const action = typeof req.query.action === "string" ? req.query.action.trim() : "";
    const targetType = typeof req.query.target_type === "string" ? req.query.target_type : "all";
    const targetIdText = typeof req.query.target_id === "string" ? req.query.target_id.trim() : "";
    const from = typeof req.query.from === "string" ? req.query.from : "";
    const to = typeof req.query.to === "string" ? req.query.to : "";
    const limit = parseBoundedInt(req.query.limit, 25, 1, 100);
    const offset = parseBoundedInt(req.query.offset, 0, 0, 1000000);

    if (action && !/^[a-z0-9._-]{1,100}$/i.test(action)) {
        return res.status(400).json({ error: "Invalid action filter" });
    }
    if (!["all", "account", "post", "finance_export"].includes(targetType)) {
        return res.status(400).json({ error: "Invalid target type filter" });
    }
    let targetId = null;
    if (targetIdText) {
        if (!/^\d+$/.test(targetIdText)) {
            return res.status(400).json({ error: "Invalid target ID" });
        }
        targetId = Number.parseInt(targetIdText, 10);
        if (!Number.isInteger(targetId) || targetId <= 0) {
            return res.status(400).json({ error: "Invalid target ID" });
        }
    }
    if (from && !isValidDateOnly(from)) {
        return res.status(400).json({ error: "Invalid from date" });
    }
    if (to && !isValidDateOnly(to)) {
        return res.status(400).json({ error: "Invalid to date" });
    }
    if (from && to && from > to) {
        return res.status(400).json({ error: "from must be before or equal to to" });
    }
    if (from && to) {
        const rangeDays = Math.floor(
            (new Date(`${to}T00:00:00.000Z`).getTime() - new Date(`${from}T00:00:00.000Z`).getTime()) / 86400000
        ) + 1;
        if (rangeDays > 366) {
            return res.status(400).json({ error: "Date range cannot exceed 366 days" });
        }
    }
    if (limit === null) {
        return res.status(400).json({ error: "Limit must be between 1 and 100" });
    }
    if (offset === null) {
        return res.status(400).json({ error: "Offset is invalid" });
    }

    const where = [];
    const params = [];
    if (q) {
        const escaped = escapeLikeValue(q);
        params.push(q, `%${escaped}%`, `%${escaped}%`, `%${escaped}%`);
        where.push(`(
            a.target_id::text = $${params.length - 3}
            OR u.name ILIKE $${params.length - 2}
            OR u.email ILIKE $${params.length - 2}
            OR a.action ILIKE $${params.length - 1}
            OR a.reason ILIKE $${params.length}
        )`);
    }
    if (action) {
        params.push(action);
        where.push(`a.action = $${params.length}`);
    }
    if (targetType !== "all") {
        params.push(targetType);
        where.push(`a.target_type = $${params.length}`);
    }
    if (targetId !== null) {
        params.push(targetId);
        where.push(`a.target_id = $${params.length}`);
    }
    if (from) {
        params.push(from);
        where.push(`a.created_at >= $${params.length}::date`);
    }
    if (to) {
        params.push(to);
        where.push(`a.created_at < ($${params.length}::date + INTERVAL '1 day')`);
    }

    const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";

    try {
        const countResult = await pool.query(
            `SELECT COUNT(*)::int AS total
             FROM admin_audit_log a
             LEFT JOIN users u ON u.id = a.actor_id
             ${whereSql}`,
            params
        );
        const total = Number(countResult.rows[0]?.total) || 0;

        const dataResult = await pool.query(
            `SELECT
                a.id, a.action, a.target_type, a.target_id, a.reason,
                a.before_state, a.after_state, a.request_id, a.created_at,
                a.actor_id, u.name AS actor_name, u.email AS actor_email
             FROM admin_audit_log a
             LEFT JOIN users u ON u.id = a.actor_id
             ${whereSql}
             ORDER BY a.created_at DESC, a.id DESC
             LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
            [...params, limit, offset]
        );

        res.json({
            items: dataResult.rows.map((row) => ({
                id: row.id,
                action: row.action,
                targetType: row.target_type,
                targetId: row.target_id,
                reason: row.reason || null,
                beforeState: row.before_state || null,
                afterState: row.after_state || null,
                requestId: row.request_id || null,
                createdAt: row.created_at || null,
                actor: row.actor_name
                    ? { id: row.actor_id, name: row.actor_name, email: row.actor_email }
                    : null
            })),
            pagination: {
                limit,
                offset,
                total,
                page: Math.floor(offset / limit) + 1,
                pages: total === 0 ? 0 : Math.ceil(total / limit)
            }
        });
    } catch (error) {
        console.error("Admin audit log error:", error);
        res.status(500).json({ error: "Failed to load admin audit log" });
    }
});

app.get("/api/admin/accounts", authenticateToken, requirePermission("accounts.read"), async (req, res) => {
    try {
        const q = typeof req.query.q === "string" ? req.query.q.trim().slice(0, 120) : "";
        const status = typeof req.query.status === "string" ? req.query.status : "all";
        const type = typeof req.query.type === "string" ? req.query.type : "all";
        const role = typeof req.query.role === "string" ? req.query.role : "all";
        const sort = typeof req.query.sort === "string" ? req.query.sort : "created_at";
        const order = typeof req.query.order === "string" ? req.query.order.toLowerCase() : "desc";
        const createdFrom = typeof req.query.created_from === "string" ? req.query.created_from : "";
        const createdTo = typeof req.query.created_to === "string" ? req.query.created_to : "";
        const limit = parseBoundedInt(req.query.limit, 25, 1, 100);
        const offset = parseBoundedInt(req.query.offset, 0, 0, 1000000);

        if (!["all", "active", "suspended", "closed"].includes(status)) {
            return res.status(400).json({ error: "Invalid status filter" });
        }
        if (!["all", "creator", "business", "member"].includes(type)) {
            return res.status(400).json({ error: "Invalid account type filter" });
        }
        if (!["all", "user", "moderator", "admin"].includes(role)) {
            return res.status(400).json({ error: "Invalid role filter" });
        }
        if (!["created_at", "name", "last_active", "status"].includes(sort)) {
            return res.status(400).json({ error: "Invalid sort field" });
        }
        if (!["asc", "desc"].includes(order)) {
            return res.status(400).json({ error: "Invalid sort order" });
        }
        if (createdFrom && !isValidDateOnly(createdFrom)) {
            return res.status(400).json({ error: "Invalid created_from date" });
        }
        if (createdTo && !isValidDateOnly(createdTo)) {
            return res.status(400).json({ error: "Invalid created_to date" });
        }
        if (createdFrom && createdTo && createdFrom > createdTo) {
            return res.status(400).json({ error: "created_from must be before created_to" });
        }
        if (limit === null) {
            return res.status(400).json({ error: "Limit must be between 1 and 100" });
        }
        if (offset === null) {
            return res.status(400).json({ error: "Offset is invalid" });
        }

        const where = [];
        const params = [];

        if (q) {
            const escaped = escapeLikeValue(q);
            const handleQuery = q.startsWith("@") ? q.slice(1) : q;
            const idParam = params.length + 1;
            const likeParam = params.length + 2;
            if (handleQuery) {
                const escapedHandle = escapeLikeValue(handleQuery);
                params.push(q, `%${escaped}%`, `%${escaped}%`, `%${escapedHandle}%`);
                where.push(`(u.id::text = $${idParam} OR u.name ILIKE $${likeParam} OR u.email ILIKE $${likeParam + 1} OR u.username ILIKE $${likeParam + 2})`);
            } else {
                params.push(q, `%${escaped}%`, `%${escaped}%`);
                where.push(`(u.id::text = $${idParam} OR u.name ILIKE $${likeParam} OR u.email ILIKE $${likeParam + 1})`);
            }
        }
        if (status !== "all") {
            params.push(status);
            where.push(`u.account_status = $${params.length}`);
        }
        if (type === "creator") {
            where.push("u.is_creator = TRUE");
        } else if (type === "business") {
            where.push("COALESCE(u.account_type, 'creator') = 'business'");
        } else if (type === "member") {
            where.push("u.is_creator = FALSE AND COALESCE(u.account_type, 'creator') <> 'business'");
        }
        if (role !== "all") {
            params.push(role);
            where.push(`u.role = $${params.length}`);
        }
        if (createdFrom) {
            params.push(createdFrom);
            where.push(`u.created_at >= $${params.length}::date`);
        }
        if (createdTo) {
            params.push(createdTo);
            where.push(`u.created_at < ($${params.length}::date + INTERVAL '1 day')`);
        }

        const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";
        const sortExpressions = {
            created_at: "u.created_at",
            name: "LOWER(u.name)",
            last_active: "last_activity_at",
            status: "u.account_status"
        };
        const direction = order === "asc" ? "ASC" : "DESC";
        const orderSql = `ORDER BY ${sortExpressions[sort]} ${direction} NULLS LAST, u.id ${direction}`;

        const countResult = await pool.query(
            `SELECT COUNT(*)::int AS total FROM users u ${whereSql}`,
            params
        );
        const total = countResult.rows[0].total;

        const dataParams = [...params, limit, offset];
        const dataResult = await pool.query(
            `SELECT
                u.id, u.name, u.email, u.username, u.role, u.is_creator, u.is_active_creator,
                u.account_type, u.account_status, u.account_status_reason,
                u.account_status_updated_at, u.created_at, u.credits, u.badge_level,
                u.active_until,
                cp.profile_image,
                bp.company_name,
                GREATEST(
                    u.created_at,
                    (SELECT MAX(p.created_at) FROM posts p WHERE p.user_id = u.id),
                    (SELECT MAX(t.created_at) FROM transactions t WHERE t.creator_id = u.id),
                    (SELECT MAX(m.created_at) FROM messages m WHERE m.sender_id = u.id)
                ) AS last_activity_at
             FROM users u
             LEFT JOIN creators_page cp ON cp.user_id = u.id
             LEFT JOIN business_profiles bp ON bp.user_id = u.id
             ${whereSql}
             ${orderSql}
             LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
            dataParams
        );

        res.json({
            items: dataResult.rows.map(mapAccountSummary),
            pagination: {
                limit,
                offset,
                total,
                page: Math.floor(offset / limit) + 1,
                pages: total === 0 ? 0 : Math.ceil(total / limit)
            }
        });
    } catch (error) {
        console.error("Admin accounts list error:", error);
        res.status(500).json({ error: "Failed to load accounts" });
    }
});

app.get("/api/admin/accounts/:id", authenticateToken, requirePermission("accounts.read"), async (req, res) => {
    const accountId = parseAccountId(req.params.id);
    if (!accountId) {
        return res.status(400).json({ error: "Invalid account ID" });
    }

    try {
        const result = await pool.query(
            `SELECT
                u.id, u.name, u.email, u.username, u.role, u.is_creator, u.is_active_creator,
                u.account_type, u.account_status, u.account_status_reason,
                u.account_status_updated_at, u.account_status_updated_by,
                u.created_at, u.credits, u.badge_level, u.active_until, u.last_sale_at,
                u.referral_code, u.bio, u.categories,
                cp.profile_image, cp.bio AS creator_bio, cp.socials,
                bp.company_name, bp.industry, bp.logo_url,
                ab.name AS status_updated_by_name,
                GREATEST(
                    u.created_at,
                    (SELECT MAX(p.created_at) FROM posts p WHERE p.user_id = u.id),
                    (SELECT MAX(t.created_at) FROM transactions t WHERE t.creator_id = u.id),
                    (SELECT MAX(m.created_at) FROM messages m WHERE m.sender_id = u.id)
                ) AS last_activity_at,
                (SELECT COUNT(*)::int FROM posts p WHERE p.user_id = u.id) AS post_count,
                (SELECT COUNT(*)::int FROM transactions t WHERE t.creator_id = u.id) AS transaction_count,
                (SELECT COUNT(*)::int FROM reports r
                    JOIN posts p ON p.id = r.post_id
                    WHERE p.user_id = u.id AND r.status = 'pending') AS open_report_count,
                (SELECT COUNT(*)::int FROM subscriptions s
                    WHERE s.creator_id = u.id AND s.end_date > CURRENT_DATE
                    AND s.payment_status = 'completed') AS active_subscriber_count
             FROM users u
             LEFT JOIN creators_page cp ON cp.user_id = u.id
             LEFT JOIN business_profiles bp ON bp.user_id = u.id
             LEFT JOIN users ab ON ab.id = u.account_status_updated_by
             WHERE u.id = $1`,
            [accountId]
        );

        if (result.rowCount === 0) {
            return res.status(404).json({ error: "Account not found" });
        }

        const row = result.rows[0];
        const account = mapAccountSummary(row);
        account.bio = row.creator_bio || row.bio || null;
        account.categories = row.categories || [];
        account.referralCode = row.referral_code || null;
        account.lastSaleAt = row.last_sale_at || null;
        account.socials = row.socials || {};
        account.industry = row.industry || null;
        account.logoUrl = row.logo_url || null;

        res.json({
            account,
            access: {
                status: account.accountStatus,
                reason: account.accountStatusReason,
                updatedAt: account.accountStatusUpdatedAt,
                updatedBy: row.status_updated_by_name
                    ? { id: row.account_status_updated_by, name: row.status_updated_by_name }
                    : null
            },
            creator: {
                isCreator: account.isCreator,
                isActiveCreator: account.isActiveCreator,
                badgeLevel: account.badgeLevel,
                activeUntil: account.activeUntil,
                lastSaleAt: account.lastSaleAt,
                referralCode: account.referralCode,
                subscriberCount: row.active_subscriber_count || 0
            },
            activity: {
                lastActivityAt: account.lastActivityAt,
                postCount: row.post_count || 0,
                transactionCount: row.transaction_count || 0,
                openReportCount: row.open_report_count || 0
            }
        });
    } catch (error) {
        console.error("Admin account detail error:", error);
        res.status(500).json({ error: "Failed to load account" });
    }
});

app.get("/api/admin/accounts/:id/activity", authenticateToken, requirePermission("accounts.read"), async (req, res) => {
    const accountId = parseAccountId(req.params.id);
    if (!accountId) {
        return res.status(400).json({ error: "Invalid account ID" });
    }

    const type = typeof req.query.type === "string" ? req.query.type : "all";
    const limit = parseBoundedInt(req.query.limit, 10, 1, 50);
    const offset = parseBoundedInt(req.query.offset, 0, 0, 1000000);

    if (!["all", "posts", "transactions"].includes(type)) {
        return res.status(400).json({ error: "Invalid activity type" });
    }
    if (limit === null) {
        return res.status(400).json({ error: "Limit must be between 1 and 50" });
    }
    if (offset === null) {
        return res.status(400).json({ error: "Offset is invalid" });
    }

    try {
        const exists = await pool.query("SELECT 1 FROM users WHERE id = $1", [accountId]);
        if (exists.rowCount === 0) {
            return res.status(404).json({ error: "Account not found" });
        }

        const counts = await pool.query(
            `SELECT
                (SELECT COUNT(*)::int FROM posts WHERE user_id = $1) AS post_count,
                (SELECT COUNT(*)::int FROM transactions WHERE creator_id = $1) AS transaction_count`,
            [accountId]
        );
        const postCount = counts.rows[0].post_count;
        const transactionCount = counts.rows[0].transaction_count;
        const total = type === "posts" ? postCount : type === "transactions" ? transactionCount : postCount + transactionCount;

        const branches = [];
        if (type !== "transactions") {
            branches.push(`
                SELECT 'post' AS kind, p.id, p.type AS subtype,
                       COALESCE(NULLIF(p.title, ''), LEFT(p.caption, 140)) AS summary,
                       p.status, p.created_at
                FROM posts p
                WHERE p.user_id = $1
            `);
        }
        if (type !== "posts") {
            branches.push(`
                SELECT 'transaction' AS kind, t.id, t.type AS subtype,
                       COALESCE(NULLIF(t.description, ''), t.type) AS summary,
                       t.status, t.created_at
                FROM transactions t
                WHERE t.creator_id = $1
            `);
        }

        const result = await pool.query(
            `SELECT * FROM (${branches.join(" UNION ALL ")}) AS activity
             ORDER BY created_at DESC, id DESC
             LIMIT $2 OFFSET $3`,
            [accountId, limit, offset]
        );

        res.json({
            items: result.rows.map((row) => ({
                kind: row.kind,
                id: row.id,
                subtype: row.subtype || null,
                summary: row.summary || null,
                status: row.status || null,
                createdAt: row.created_at
            })),
            pagination: {
                limit,
                offset,
                total,
                page: Math.floor(offset / limit) + 1,
                pages: total === 0 ? 0 : Math.ceil(total / limit)
            }
        });
    } catch (error) {
        console.error("Admin account activity error:", error);
        res.status(500).json({ error: "Failed to load account activity" });
    }
});

app.get("/api/admin/accounts/:id/audit", authenticateToken, requirePermission("accounts.read"), async (req, res) => {
    const accountId = parseAccountId(req.params.id);
    if (!accountId) {
        return res.status(400).json({ error: "Invalid account ID" });
    }

    const limit = parseBoundedInt(req.query.limit, 20, 1, 100);
    const offset = parseBoundedInt(req.query.offset, 0, 0, 1000000);

    if (limit === null) {
        return res.status(400).json({ error: "Limit must be between 1 and 100" });
    }
    if (offset === null) {
        return res.status(400).json({ error: "Offset is invalid" });
    }

    try {
        const exists = await pool.query("SELECT 1 FROM users WHERE id = $1", [accountId]);
        if (exists.rowCount === 0) {
            return res.status(404).json({ error: "Account not found" });
        }

        const countResult = await pool.query(
            `SELECT COUNT(*)::int AS total
             FROM admin_audit_log
             WHERE target_type = 'account' AND target_id = $1`,
            [accountId]
        );
        const total = countResult.rows[0].total;

        const result = await pool.query(
            `SELECT
                a.id, a.action, a.target_type, a.target_id, a.reason,
                a.before_state, a.after_state, a.request_id, a.created_at,
                a.actor_id, u.name AS actor_name, u.email AS actor_email
             FROM admin_audit_log a
             LEFT JOIN users u ON u.id = a.actor_id
             WHERE a.target_type = 'account' AND a.target_id = $1
             ORDER BY a.created_at DESC, a.id DESC
             LIMIT $2 OFFSET $3`,
            [accountId, limit, offset]
        );

        res.json({
            items: result.rows.map((row) => ({
                id: row.id,
                action: row.action,
                targetType: row.target_type,
                targetId: row.target_id,
                reason: row.reason,
                beforeState: row.before_state,
                afterState: row.after_state,
                requestId: row.request_id,
                createdAt: row.created_at,
                actor: row.actor_name
                    ? { id: row.actor_id, name: row.actor_name, email: row.actor_email }
                    : null
            })),
            pagination: {
                limit,
                offset,
                total,
                page: Math.floor(offset / limit) + 1,
                pages: total === 0 ? 0 : Math.ceil(total / limit)
            }
        });
    } catch (error) {
        console.error("Admin account audit error:", error);
        res.status(500).json({ error: "Failed to load account audit history" });
    }
});

// ========== Admin Posts ==========

const ADMIN_POST_TYPES = Object.freeze(["image", "video", "audio", "article", "gallery", "text"]);
const ADMIN_POST_STATUSES = Object.freeze(["pending", "approved", "flagged", "restricted"]);
const ADMIN_POST_VISIBILITIES = Object.freeze(["public", "followers", "private", "restricted"]);
const ADMIN_POST_LIFECYCLES = Object.freeze(["all", "active", "expired", "scheduled", "drafts"]);
const ADMIN_POST_SORTS = Object.freeze([
    "newest",
    "oldest",
    "expiry",
    "expiry_desc",
    "reports",
    "views",
    "shares",
    "engagement"
]);

const ADMIN_POST_LIFECYCLE_SELECT = `CASE
    WHEN p.is_draft = TRUE THEN 'draft'
    WHEN p.expires_at <= NOW() THEN 'expired'
    WHEN p.scheduled_at IS NOT NULL AND p.scheduled_at > NOW() THEN 'scheduled'
    ELSE 'active'
END`;

const ADMIN_POST_LIFECYCLE_CONDITIONS = Object.freeze({
    active: "p.is_draft = FALSE AND p.expires_at > NOW()",
    expired: "p.expires_at <= NOW()",
    scheduled: "p.is_draft = FALSE AND p.expires_at > NOW() AND p.scheduled_at IS NOT NULL AND p.scheduled_at > NOW()",
    drafts: "p.is_draft = TRUE"
});

function mapAdminPostPerson(row, prefix) {
    const id = row[`${prefix}_id`];
    if (id === null || id === undefined) return null;
    return {
        id,
        name: row[`${prefix}_name`] || null,
        username: row[`${prefix}_username`] || null,
        profileImage: row[`${prefix}_profile_image`] || null,
        badgeLevel: row[`${prefix}_badge_level`] || 0
    };
}

function mapAdminPostSummary(row) {
    return {
        id: row.id,
        userId: row.user_id,
        type: row.type,
        title: row.title,
        captionPreview: row.caption_preview || null,
        tags: Array.isArray(row.tags) ? row.tags : [],
        isDraft: !!row.is_draft,
        isPremium: !!row.is_premium,
        isCopost: !!row.is_copost,
        scheduledAt: row.scheduled_at || null,
        visibility: row.visibility || "public",
        status: row.status || "pending",
        lifecycle: row.lifecycle,
        views: row.views || 0,
        shares: row.shares || 0,
        likeCount: row.like_count || 0,
        commentCount: row.comment_count || 0,
        reportCount: row.report_count || 0,
        firstImage: typeof row.first_image === "string"
            ? row.first_image
            : (row.first_image && (row.first_image.url || row.first_image.src)) || null,
        createdAt: row.created_at,
        expiresAt: row.expires_at,
        extendedDays: row.extended_days || 0,
        creator: mapAdminPostPerson(row, "creator"),
        cohost: mapAdminPostPerson(row, "cohost"),
        campaign: row.campaign_id
            ? {
                id: row.campaign_id,
                title: row.campaign_title,
                status: row.campaign_status
            }
            : null
    };
}

app.get("/api/admin/posts", authenticateToken, requirePermission("posts.read"), async (req, res) => {
    const search = typeof req.query.search === "string"
        ? req.query.search.trim().slice(0, 120)
        : "";
    const creator = typeof req.query.creator === "string"
        ? req.query.creator.trim().slice(0, 120)
        : "";
    const lifecycle = typeof req.query.lifecycle === "string" ? req.query.lifecycle : "all";
    const type = typeof req.query.type === "string" ? req.query.type : "all";
    const status = typeof req.query.status === "string" ? req.query.status : "all";
    const visibility = typeof req.query.visibility === "string" ? req.query.visibility : "all";
    const reports = typeof req.query.reports === "string" ? req.query.reports : "all";
    const sort = typeof req.query.sort === "string" ? req.query.sort : "newest";
    const createdFrom = typeof req.query.created_from === "string" ? req.query.created_from : "";
    const createdTo = typeof req.query.created_to === "string" ? req.query.created_to : "";
    const expiresFrom = typeof req.query.expires_from === "string" ? req.query.expires_from : "";
    const expiresTo = typeof req.query.expires_to === "string" ? req.query.expires_to : "";
    const limit = parseBoundedInt(req.query.limit, 25, 1, 100);
    const offset = parseBoundedInt(req.query.offset, 0, 0, 1000000);

    if (!ADMIN_POST_LIFECYCLES.includes(lifecycle)) {
        return res.status(400).json({ error: "Invalid lifecycle filter" });
    }
    if (type !== "all" && !ADMIN_POST_TYPES.includes(type)) {
        return res.status(400).json({ error: "Invalid content type filter" });
    }
    if (status !== "all" && !ADMIN_POST_STATUSES.includes(status)) {
        return res.status(400).json({ error: "Invalid moderation status filter" });
    }
    if (visibility !== "all" && !ADMIN_POST_VISIBILITIES.includes(visibility)) {
        return res.status(400).json({ error: "Invalid visibility filter" });
    }
    if (!["all", "reported", "unreported"].includes(reports)) {
        return res.status(400).json({ error: "Invalid reports filter" });
    }
    if (!ADMIN_POST_SORTS.includes(sort)) {
        return res.status(400).json({ error: "Invalid sort option" });
    }
    if (createdFrom && !isValidDateOnly(createdFrom)) {
        return res.status(400).json({ error: "Invalid created_from date" });
    }
    if (createdTo && !isValidDateOnly(createdTo)) {
        return res.status(400).json({ error: "Invalid created_to date" });
    }
    if (createdFrom && createdTo && createdFrom > createdTo) {
        return res.status(400).json({ error: "created_from must be before created_to" });
    }
    if (expiresFrom && !isValidDateOnly(expiresFrom)) {
        return res.status(400).json({ error: "Invalid expires_from date" });
    }
    if (expiresTo && !isValidDateOnly(expiresTo)) {
        return res.status(400).json({ error: "Invalid expires_to date" });
    }
    if (expiresFrom && expiresTo && expiresFrom > expiresTo) {
        return res.status(400).json({ error: "expires_from must be before expires_to" });
    }
    if (limit === null) {
        return res.status(400).json({ error: "Limit must be between 1 and 100" });
    }
    if (offset === null) {
        return res.status(400).json({ error: "Offset is invalid" });
    }

    try {
        const conditions = [];
        const params = [];

        if (search) {
            const escaped = escapeLikeValue(search);
            const exactParam = params.length + 1;
            params.push(search, `%${escaped}%`);
            const likeParam = params.length;
            conditions.push(`(
                p.id::text = $${exactParam}
                OR p.title ILIKE $${likeParam}
                OR p.caption ILIKE $${likeParam}
                OR COALESCE(array_to_string(p.tags, ' '), '') ILIKE $${likeParam}
                OR u.name ILIKE $${likeParam}
                OR u.username ILIKE $${likeParam}
            )`);
        }
        if (creator) {
            const escaped = escapeLikeValue(creator);
            const exactParam = params.length + 1;
            params.push(creator, `%${escaped}%`, `%${escaped}%`);
            conditions.push(`(
                u.id::text = $${exactParam}
                OR u.name ILIKE $${exactParam + 1}
                OR u.username ILIKE $${exactParam + 2}
            )`);
        }
        if (type !== "all") {
            params.push(type);
            conditions.push(`p.type = $${params.length}`);
        }
        if (status !== "all") {
            params.push(status);
            conditions.push(`p.status = $${params.length}`);
        }
        if (visibility !== "all") {
            params.push(visibility);
            conditions.push(`p.visibility = $${params.length}`);
        }
        if (reports === "reported") {
            conditions.push("EXISTS (SELECT 1 FROM reports rp WHERE rp.post_id = p.id)");
        } else if (reports === "unreported") {
            conditions.push("NOT EXISTS (SELECT 1 FROM reports rp WHERE rp.post_id = p.id)");
        }
        if (createdFrom) {
            params.push(createdFrom);
            conditions.push(`p.created_at >= $${params.length}::date`);
        }
        if (createdTo) {
            params.push(createdTo);
            conditions.push(`p.created_at < ($${params.length}::date + INTERVAL '1 day')`);
        }
        if (expiresFrom) {
            params.push(expiresFrom);
            conditions.push(`p.expires_at >= $${params.length}::date`);
        }
        if (expiresTo) {
            params.push(expiresTo);
            conditions.push(`p.expires_at < ($${params.length}::date + INTERVAL '1 day')`);
        }

        const filterWhereSql = conditions.length ? `WHERE ${conditions.join(" AND ")}` : "";
        const whereConditions = [...conditions];
        if (lifecycle !== "all") {
            whereConditions.push(ADMIN_POST_LIFECYCLE_CONDITIONS[lifecycle]);
        }
        const whereSql = whereConditions.length ? `WHERE ${whereConditions.join(" AND ")}` : "";

        const orderBy = {
            newest: "p.created_at DESC, p.id DESC",
            oldest: "p.created_at ASC, p.id ASC",
            expiry: "p.expires_at ASC, p.id DESC",
            expiry_desc: "p.expires_at DESC, p.id DESC",
            reports: "report_count DESC, p.created_at DESC, p.id DESC",
            views: "p.views DESC NULLS LAST, p.created_at DESC, p.id DESC",
            shares: "p.shares DESC NULLS LAST, p.created_at DESC, p.id DESC",
            engagement: "(COALESCE(p.views, 0) + COALESCE(p.shares, 0) + (SELECT COUNT(*) FROM likes le WHERE le.post_id = p.id) + (SELECT COUNT(*) FROM comments ce WHERE ce.post_id = p.id)) DESC, p.created_at DESC, p.id DESC"
        }[sort];

        const totalResult = await pool.query(
            `SELECT COUNT(*)::int AS total
             FROM posts p
             LEFT JOIN users u ON u.id = p.user_id
             ${whereSql}`,
            params
        );
        const total = totalResult.rows[0].total;

        const lifecycleCountsResult = await pool.query(
            `SELECT
                COUNT(*)::int AS total,
                (COUNT(*) FILTER (WHERE ${ADMIN_POST_LIFECYCLE_CONDITIONS.active}))::int AS active,
                (COUNT(*) FILTER (WHERE ${ADMIN_POST_LIFECYCLE_CONDITIONS.expired}))::int AS expired,
                (COUNT(*) FILTER (WHERE ${ADMIN_POST_LIFECYCLE_CONDITIONS.scheduled}))::int AS scheduled,
                (COUNT(*) FILTER (WHERE ${ADMIN_POST_LIFECYCLE_CONDITIONS.drafts}))::int AS drafts
             FROM posts p
             LEFT JOIN users u ON u.id = p.user_id
             ${filterWhereSql}`,
            params
        );
        const lifecycleCounts = lifecycleCountsResult.rows[0];

        const dataResult = await pool.query(
            `SELECT
                p.id, p.user_id, p.type, p.title,
                CASE
                    WHEN LENGTH(COALESCE(p.caption, '')) > 220
                    THEN LEFT(p.caption, 220) || '...'
                    ELSE p.caption
                END AS caption_preview,
                array_to_json(p.tags) AS tags,
                p.created_at, p.expires_at, p.extended_days,
                p.is_draft, p.is_premium, p.is_copost, p.scheduled_at,
                p.visibility, p.views, p.shares, p.status,
                CASE
                    WHEN jsonb_typeof(p.images) = 'array' AND jsonb_array_length(p.images) > 0
                    THEN p.images->0
                    ELSE NULL
                END AS first_image,
                ${ADMIN_POST_LIFECYCLE_SELECT} AS lifecycle,
                u.id AS creator_id, u.name AS creator_name, u.username AS creator_username,
                u.badge_level AS creator_badge_level, cp.profile_image AS creator_profile_image,
                hu.id AS cohost_id, hu.name AS cohost_name, hu.username AS cohost_username,
                hu.badge_level AS cohost_badge_level, hcp.profile_image AS cohost_profile_image,
                (SELECT COUNT(*)::int FROM reports r WHERE r.post_id = p.id) AS report_count,
                (SELECT COUNT(*)::int FROM likes l WHERE l.post_id = p.id) AS like_count,
                (SELECT COUNT(*)::int FROM comments c WHERE c.post_id = p.id) AS comment_count,
                lc.id AS campaign_id, lc.title AS campaign_title, lc.status AS campaign_status
             FROM posts p
             LEFT JOIN users u ON u.id = p.user_id
             LEFT JOIN creators_page cp ON cp.user_id = p.user_id
             LEFT JOIN users hu ON hu.id = p.cohost_host_id
             LEFT JOIN creators_page hcp ON hcp.user_id = p.cohost_host_id
             LEFT JOIN LATERAL (
                SELECT c.id, c.title, c.status
                FROM campaign_proposals cpj
                JOIN campaigns c ON c.id = cpj.campaign_id
                WHERE cpj.post_id = p.id
                ORDER BY cpj.id DESC
                LIMIT 1
             ) lc ON TRUE
             ${whereSql}
             ORDER BY ${orderBy}
             LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
            [...params, limit, offset]
        );

        res.json({
            items: dataResult.rows.map(mapAdminPostSummary),
            total,
            lifecycleCounts: {
                all: lifecycleCounts.total || 0,
                active: lifecycleCounts.active || 0,
                expired: lifecycleCounts.expired || 0,
                scheduled: lifecycleCounts.scheduled || 0,
                drafts: lifecycleCounts.drafts || 0
            },
            pagination: {
                limit,
                offset,
                total,
                page: Math.floor(offset / limit) + 1,
                pages: total === 0 ? 0 : Math.ceil(total / limit)
            }
        });
    } catch (error) {
        console.error("Admin posts list error:", error);
        res.status(500).json({ error: "Failed to load posts" });
    }
});

app.get("/api/admin/posts/:id/history", authenticateToken, requirePermission("posts.read"), async (req, res) => {
    const postId = parseAccountId(req.params.id);
    if (!postId) {
        return res.status(400).json({ error: "Invalid post ID" });
    }

    const limit = parseBoundedInt(req.query.limit, 20, 1, 100);
    const offset = parseBoundedInt(req.query.offset, 0, 0, 1000000);
    if (limit === null) {
        return res.status(400).json({ error: "Limit must be between 1 and 100" });
    }
    if (offset === null) {
        return res.status(400).json({ error: "Offset is invalid" });
    }

    try {
        const exists = await pool.query("SELECT 1 FROM posts WHERE id = $1", [postId]);
        if (exists.rowCount === 0) {
            return res.status(404).json({ error: "Post not found" });
        }

        const countResult = await pool.query(
            `SELECT COUNT(*)::int AS total
             FROM admin_audit_log
             WHERE target_type = 'post' AND target_id = $1`,
            [postId]
        );
        const total = countResult.rows[0].total;

        const result = await pool.query(
            `SELECT
                a.id, a.action, a.reason, a.before_state, a.after_state,
                a.request_id, a.created_at, a.actor_id,
                u.name AS actor_name, u.email AS actor_email
             FROM admin_audit_log a
             LEFT JOIN users u ON u.id = a.actor_id
             WHERE a.target_type = 'post' AND a.target_id = $1
             ORDER BY a.created_at DESC, a.id DESC
             LIMIT $2 OFFSET $3`,
            [postId, limit, offset]
        );

        res.json({
            items: result.rows.map((row) => ({
                id: row.id,
                action: row.action,
                reason: row.reason,
                beforeState: row.before_state,
                afterState: row.after_state,
                requestId: row.request_id,
                createdAt: row.created_at,
                actor: row.actor_name
                    ? { id: row.actor_id, name: row.actor_name, email: row.actor_email }
                    : null
            })),
            total,
            pagination: {
                limit,
                offset,
                total,
                page: Math.floor(offset / limit) + 1,
                pages: total === 0 ? 0 : Math.ceil(total / limit)
            }
        });
    } catch (error) {
        console.error("Admin post history error:", error);
        res.status(500).json({ error: "Failed to load post history" });
    }
});

app.get("/api/admin/posts/:id", authenticateToken, requirePermission("posts.read"), async (req, res) => {
    const postId = parseAccountId(req.params.id);
    if (!postId) {
        return res.status(400).json({ error: "Invalid post ID" });
    }

    try {
        const result = await pool.query(
            `SELECT
                p.id, p.user_id, p.type, p.title, p.caption, p.tags, p.images,
                p.video_url, p.audio_url, p.duration, p.read_time,
                p.created_at, p.expires_at, p.extended_days,
                p.is_draft, p.is_premium, p.is_copost, p.scheduled_at,
                p.visibility, p.views, p.shares, p.status,
                p.cohost_request_id, p.cohost_host_id,
                ${ADMIN_POST_LIFECYCLE_SELECT} AS lifecycle,
                u.id AS creator_id, u.name AS creator_name, u.username AS creator_username,
                u.badge_level AS creator_badge_level, cp.profile_image AS creator_profile_image,
                hu.id AS cohost_id, hu.name AS cohost_name, hu.username AS cohost_username,
                hu.badge_level AS cohost_badge_level, hcp.profile_image AS cohost_profile_image,
                (SELECT COUNT(*)::int FROM reports r WHERE r.post_id = p.id) AS report_count,
                (SELECT COUNT(*)::int FROM reports r WHERE r.post_id = p.id AND r.status = 'pending') AS open_report_count,
                (SELECT COUNT(*)::int FROM reports r WHERE r.post_id = p.id AND r.status = 'resolved') AS resolved_report_count,
                (SELECT MAX(r.timestamp) FROM reports r WHERE r.post_id = p.id) AS latest_report_at,
                (SELECT COALESCE(array_agg(DISTINCT r.reason::text), ARRAY[]::text[])
                 FROM reports r WHERE r.post_id = p.id) AS report_reasons,
                (SELECT COUNT(*)::int FROM likes l WHERE l.post_id = p.id) AS like_count,
                (SELECT COUNT(*)::int FROM comments c WHERE c.post_id = p.id) AS comment_count,
                (SELECT COUNT(*)::int FROM bookmarks b WHERE b.post_id = p.id) AS bookmark_count,
                lc.id AS campaign_id, lc.title AS campaign_title, lc.status AS campaign_status,
                cr.status AS cohost_request_status
             FROM posts p
             LEFT JOIN users u ON u.id = p.user_id
             LEFT JOIN creators_page cp ON cp.user_id = p.user_id
             LEFT JOIN users hu ON hu.id = p.cohost_host_id
             LEFT JOIN creators_page hcp ON hcp.user_id = p.cohost_host_id
             LEFT JOIN cohost_requests cr ON cr.id = p.cohost_request_id
             LEFT JOIN LATERAL (
                SELECT c.id, c.title, c.status
                FROM campaign_proposals cpj
                JOIN campaigns c ON c.id = cpj.campaign_id
                WHERE cpj.post_id = p.id
                ORDER BY cpj.id DESC
                LIMIT 1
             ) lc ON TRUE
             WHERE p.id = $1`,
            [postId]
        );

        if (result.rowCount === 0) {
            return res.status(404).json({ error: "Post not found" });
        }

        const row = result.rows[0];
        const canReadModeration = req.staff.permissions.includes("moderation.read");
        let reports = null;
        if (canReadModeration) {
            const reportResult = await pool.query(
                `SELECT id, reason, message, status, timestamp
                 FROM reports
                 WHERE post_id = $1
                 ORDER BY timestamp DESC NULLS LAST, id DESC
                 LIMIT 20`,
                [postId]
            );
            reports = reportResult.rows.map((report) => ({
                id: report.id,
                reason: report.reason,
                message: report.message || "",
                status: report.status || "pending",
                reportedAt: report.timestamp
            }));
        }

        res.json({
            post: {
                id: row.id,
                userId: row.user_id,
                type: row.type,
                title: row.title,
                caption: row.caption,
                tags: Array.isArray(row.tags) ? row.tags : [],
                images: Array.isArray(row.images) ? row.images : [],
                videoUrl: row.video_url || null,
                audioUrl: row.audio_url || null,
                duration: row.duration || null,
                readTime: row.read_time || null,
                createdAt: row.created_at,
                expiresAt: row.expires_at,
                extendedDays: row.extended_days || 0,
                isDraft: !!row.is_draft,
                isPremium: !!row.is_premium,
                isCopost: !!row.is_copost,
                scheduledAt: row.scheduled_at || null,
                visibility: row.visibility || "public",
                status: row.status || "pending",
                lifecycle: row.lifecycle,
                views: row.views || 0,
                shares: row.shares || 0,
                cohostRequestId: row.cohost_request_id || null
            },
            creator: mapAdminPostPerson(row, "creator"),
            cohost: mapAdminPostPerson(row, "cohost"),
            engagement: {
                views: row.views || 0,
                shares: row.shares || 0,
                likes: row.like_count || 0,
                comments: row.comment_count || 0,
                bookmarks: row.bookmark_count || 0
            },
            moderation: {
                status: row.status || "pending",
                visibility: row.visibility || "public",
                reportCount: row.report_count || 0,
                openReportCount: row.open_report_count || 0,
                resolvedReportCount: row.resolved_report_count || 0,
                latestReportAt: row.latest_report_at || null,
                reportReasons: Array.isArray(row.report_reasons) ? row.report_reasons.filter(Boolean) : [],
                reports,
                reportsRestricted: !canReadModeration
            },
            relationships: {
                campaign: row.campaign_id
                    ? {
                        id: row.campaign_id,
                        title: row.campaign_title,
                        status: row.campaign_status
                    }
                    : null,
                cohostRequest: row.cohost_request_id
                    ? {
                        id: row.cohost_request_id,
                        status: row.cohost_request_status || null
                    }
                    : null
            }
        });
    } catch (error) {
        console.error("Admin post detail error:", error);
        res.status(500).json({ error: "Failed to load post" });
    }
});

async function changeAccountAccessStatus(req, res, options) {
    const accountId = parseAccountId(req.params.id);
    if (!accountId) {
        return res.status(400).json({ error: "Invalid account ID" });
    }

    const reason = typeof req.body?.reason === "string" ? req.body.reason.trim() : "";
    if (reason.length < 3) {
        return res.status(400).json({ error: "A reason of at least 3 characters is required" });
    }
    if (reason.length > 500) {
        return res.status(400).json({ error: "Reason must be 500 characters or fewer" });
    }
    if (accountId === req.staff.id) {
        return res.status(400).json({ error: "You cannot change your own access status" });
    }

    let client;
    try {
        client = await pool.connect();
        await client.query("BEGIN");

        const currentResult = await client.query(
            `SELECT id, name, email, role, account_status, account_status_reason
             FROM users
             WHERE id = $1
             FOR UPDATE`,
            [accountId]
        );
        if (currentResult.rowCount === 0) {
            await client.query("ROLLBACK");
            return res.status(404).json({ error: "Account not found" });
        }

        const current = currentResult.rows[0];
        const currentStatus = current.account_status || "active";

        if (currentStatus === options.nextStatus) {
            await client.query("ROLLBACK");
            return res.status(409).json({
                error: `Account is already ${options.nextStatus}`,
                accountStatus: currentStatus
            });
        }
        if (!options.allowedFrom.includes(currentStatus)) {
            await client.query("ROLLBACK");
            return res.status(409).json({
                error: `Cannot ${options.actionLabel} an account with status ${currentStatus}`,
                accountStatus: currentStatus
            });
        }

        const beforeState = {
            accountStatus: currentStatus,
            reason: current.account_status_reason || null
        };
        const afterState = {
            accountStatus: options.nextStatus,
            reason
        };

        const updateResult = await client.query(
            `UPDATE users
             SET account_status = $1,
                 account_status_reason = $2,
                 account_status_updated_at = NOW(),
                 account_status_updated_by = $3
             WHERE id = $4
             RETURNING id, name, email, role, account_type, is_creator, is_active_creator,
                       account_status, account_status_reason, account_status_updated_at, created_at`,
            [options.nextStatus, reason, req.staff.id, accountId]
        );
        const updated = updateResult.rows[0];

        const requestId = getRequestId(req);
        const auditResult = await client.query(
            `INSERT INTO admin_audit_log
                (actor_id, action, target_type, target_id, reason, before_state, after_state, request_id)
             VALUES ($1, $2, 'account', $3, $4, $5::jsonb, $6::jsonb, $7)
             RETURNING id, created_at`,
            [
                req.staff.id,
                options.action,
                accountId,
                reason,
                JSON.stringify(beforeState),
                JSON.stringify(afterState),
                requestId
            ]
        );

        await client.query("COMMIT");
        setCachedAccountStatus(accountId, options.nextStatus);

        res.json({
            message: options.message,
            changed: true,
            account: {
                id: updated.id,
                name: updated.name,
                email: updated.email,
                role: updated.role,
                accountType: updated.account_type || "creator",
                isCreator: !!updated.is_creator,
                isActiveCreator: !!updated.is_active_creator,
                accountStatus: updated.account_status,
                accountStatusReason: updated.account_status_reason,
                accountStatusUpdatedAt: updated.account_status_updated_at,
                createdAt: updated.created_at
            },
            audit: {
                id: auditResult.rows[0].id,
                createdAt: auditResult.rows[0].created_at,
                requestId
            }
        });
    } catch (error) {
        if (client) {
            try {
                await client.query("ROLLBACK");
            } catch (rollbackError) {
                console.error("Account status rollback error:", rollbackError.message);
            }
        }
        console.error(`Admin account ${options.action} error:`, error);
        res.status(500).json({ error: "Failed to update account status" });
    } finally {
        if (client) client.release();
    }
}

app.post(
    "/api/admin/accounts/:id/suspend",
    authenticateToken,
    requirePermission("accounts.status"),
    (req, res) => changeAccountAccessStatus(req, res, {
        nextStatus: "suspended",
        allowedFrom: ["active"],
        action: "account.suspend",
        actionLabel: "suspend",
        message: "Account suspended"
    })
);

app.post(
    "/api/admin/accounts/:id/reinstate",
    authenticateToken,
    requirePermission("accounts.status"),
    (req, res) => changeAccountAccessStatus(req, res, {
        nextStatus: "active",
        allowedFrom: ["suspended"],
        action: "account.reinstate",
        actionLabel: "reinstate",
        message: "Account reinstated"
    })
);

// ========== Admin Finance (read-only Stage 1) ==========

const FINANCE_CURRENCY = "KES";
const FINANCE_TIMEZONE_NOTE = "Legacy timestamps are stored without a timezone. This console filters by stored calendar dates and displays stored wall-clock values.";
const FINANCE_STATUS_VALUES = Object.freeze(["pending", "completed", "failed"]);
const FINANCE_TYPE_META = Object.freeze({
    subscription: { label: "Subscription payment", category: "Subscription", cashClass: "external receipt", direction: "credit" },
    payout: { label: "Payout", category: "Payout", cashClass: "external payout", direction: "debit" },
    referral_commission: { label: "Referral commission", category: "Creator earning", cashClass: "internal allocation", direction: "credit" },
    referral_fee: { label: "Referral fee", category: "Subscription deduction", cashClass: "internal allocation", direction: "debit" },
    platform_fee: { label: "Platform fee", category: "Platform fee", cashClass: "internal allocation", direction: "debit" },
    credit_purchase: { label: "Credit purchase", category: "Credit purchase", cashClass: "external receipt", direction: "credit" },
    reactivation_fee: { label: "Reactivation fee", category: "Reactivation", cashClass: "funding unverified", direction: "credit" },
    badge_reward: { label: "Badge credit reward", category: "Non-cash credit", cashClass: "non-cash", direction: "credit" },
    cohost_payment: { label: "Co-host payment", category: "Co-host", cashClass: "funding unverified", direction: "debit" },
    cohost_refund: { label: "Co-host refund", category: "Refund", cashClass: "non-cash", direction: "credit" },
    cohost_host_earning: { label: "Co-host host earning", category: "Creator earning", cashClass: "internal allocation", direction: "credit" },
    cohost_referrer_earning: { label: "Co-host referrer earning", category: "Creator earning", cashClass: "internal allocation", direction: "credit" },
    cohost_platform_fee: { label: "Co-host platform fee", category: "Platform fee", cashClass: "internal allocation", direction: "debit" },
    escrow_deposit: { label: "Escrow deposit", category: "Escrow", cashClass: "escrow deposit", direction: "debit" },
    escrow_release: { label: "Escrow release", category: "Escrow", cashClass: "internal allocation", direction: "credit" }
});
const FINANCE_TYPE_VALUES = Object.freeze(Object.keys(FINANCE_TYPE_META));
const FINANCE_FLOWS = Object.freeze({
    external_receipts: ["subscription", "credit_purchase", "reactivation_fee"],
    payouts: ["payout"],
    subscription: ["subscription", "referral_fee", "referral_commission", "platform_fee"],
    creator_earnings: ["referral_commission", "cohost_host_earning", "cohost_referrer_earning", "escrow_release"],
    creator_balance: ["subscription", "referral_commission", "referral_fee", "platform_fee", "reactivation_fee", "cohost_host_earning", "cohost_referrer_earning", "cohost_platform_fee", "escrow_release", "payout"],
    platform_fees: ["platform_fee", "cohost_platform_fee"],
    cohost: ["cohost_payment", "cohost_refund", "cohost_host_earning", "cohost_referrer_earning", "cohost_platform_fee"],
    escrow: ["escrow_deposit", "escrow_release"],
    credits_and_adjustments: ["credit_purchase", "reactivation_fee", "badge_reward", "cohost_refund"],
    refunds: ["cohost_refund"],
    funding_unverified: ["cohost_payment", "escrow_deposit"]
});
const FINANCE_TRANSACTION_ISSUES = Object.freeze({
    stale_pending: "Pending for more than 24 hours",
    duplicate_reference: "Reference appears more than once",
    missing_reference: "Required reference is missing",
    sign_anomaly: "Amount sign does not match the transaction type",
    split_missing: "Completed subscription has no revenue split",
    split_mismatch: "Revenue split does not match the subscription amount",
    payout_reference_local: "Completed payout still has a local reference"
});
const FINANCE_TRANSACTION_ISSUE_VALUES = Object.freeze(Object.keys(FINANCE_TRANSACTION_ISSUES));
const FINANCE_PAYOUT_ISSUES = Object.freeze(["stale_pending", "missing_reference", "sign_anomaly", "payout_reference_local"]);
const FINANCE_ESCROW_ISSUES = Object.freeze({
    missing_deposit: "Deposited campaign has no linked deposit transaction",
    missing_release: "Released campaign has no linked release transaction",
    missing_provider_ref: "M-Pesa campaign has no provider reference",
    deposit_mismatch: "Deposit total does not match escrow amount"
});
const FINANCE_ESCROW_ISSUE_VALUES = Object.freeze(Object.keys(FINANCE_ESCROW_ISSUES));
const FINANCE_KNOWN_LIMITATIONS = Object.freeze([
    "The transactions table is a typed activity record, not a balanced ledger.",
    "Transaction references are overwritten by M-Pesa receipts, so the original local reference is not retained after a callback.",
    "No provider event, callback, or settlement import tables exist, so provider matching is unavailable in Stage 1.",
    "Campaign escrow code writes pending_deposit and deposit_failed values that the deployed check constraints reject.",
    "Historical payout methods are not stored on payout transactions; the current payout setting is shown instead.",
    "Co-host and escrow transaction rows do not record whether wallet credits or M-Pesa funded the movement."
]);
const FINANCE_DEFINITIONS = Object.freeze({
    externalReceipts: "Completed positive subscription, credit-purchase, and reactivation transaction rows in the selected period. Co-host and escrow deposits are excluded because their funding source is not recorded on the transaction row.",
    platformFees: "Completed negative platform_fee and cohost_platform_fee rows in the selected period, shown as positive. Campaign escrow platform share is not recorded as a platform-fee row and is excluded.",
    creatorPayable: "Completed subscription, referral, co-host, and escrow-release earnings, plus referral/platform fee deductions and wallet-paid reactivation fees, plus completed payout rows. Pending payouts are shown separately. This is a legacy estimate, not a posted ledger balance.",
    payoutsSettled: "Completed payout transaction rows. Completion comes from the application callback and is not independently matched to provider settlement.",
    escrowHeld: "Current sum of campaigns.escrow_amount where escrow_status is deposited. This is a current position, not a historical date-filtered balance.",
    creditsOutstanding: "Current sum of users.credits. It includes free and purchased credits and is not a cash balance."
});

function financeToday() {
    return new Date().toISOString().slice(0, 10);
}

function financeDaysAgo(days) {
    const date = new Date();
    date.setUTCDate(date.getUTCDate() - days);
    return date.toISOString().slice(0, 10);
}

function parseFinanceDateRange(query, defaultDays) {
    const requestedFrom = typeof query.from === "string" ? query.from.trim() : "";
    const requestedTo = typeof query.to === "string" ? query.to.trim() : "";
    const to = requestedTo || financeToday();
    if (!isValidDateOnly(to)) return { error: "Invalid to date" };
    const from = requestedFrom || (() => {
        const base = new Date(`${to}T00:00:00.000Z`);
        base.setUTCDate(base.getUTCDate() - (defaultDays - 1));
        return base.toISOString().slice(0, 10);
    })();

    if (!isValidDateOnly(from)) return { error: "Invalid from date" };
    if (from > to) return { error: "from must be before or equal to to" };

    const fromDate = new Date(`${from}T00:00:00.000Z`);
    const toDate = new Date(`${to}T00:00:00.000Z`);
    const days = Math.floor((toDate.getTime() - fromDate.getTime()) / 86400000) + 1;
    if (days > 366) return { error: "Date range cannot exceed 366 days" };
    return { from, to, days };
}

function parseFinanceId(value) {
    const text = String(value);
    if (!/^\d+$/.test(text)) return null;
    const parsed = Number.parseInt(text, 10);
    return Number.isInteger(parsed) && parsed > 0 ? parsed : null;
}

function parseFinanceAmount(value, fieldName) {
    if (value === undefined || value === null || value === "") return { value: "" };
    if (typeof value !== "string") return { error: `Invalid ${fieldName}` };
    const text = value.trim();
    if (!/^\d{1,9}(\.\d{1,2})?$/.test(text)) return { error: `Invalid ${fieldName}` };
    return { value: text };
}

function financeTypeMeta(type) {
    return FINANCE_TYPE_META[type] || {
        label: String(type || "Unknown").replace(/_/g, " ").replace(/\b\w/g, (character) => character.toUpperCase()),
        category: "Unclassified",
        cashClass: "unclassified",
        direction: "unknown"
    };
}

function financeFlowCondition(flow, alias) {
    if (!flow || flow === "all") return "";
    if (flow === "external_receipts") {
        return `(${alias}.type IN ('subscription', 'credit_purchase') OR (${alias}.type = 'reactivation_fee' AND ${alias}.amount > 0))`;
    }
    const types = FINANCE_FLOWS[flow];
    if (!types) return "";
    return `${alias}.type IN (${types.map((type) => `'${type}'`).join(", ")})`;
}

function financeIssueCondition(issue, alias) {
    switch (issue) {
        case "stale_pending":
            return `${alias}.status = 'pending' AND ${alias}.created_at < NOW() - INTERVAL '24 hours'`;
        case "duplicate_reference":
            return `${alias}.transaction_id IS NOT NULL AND BTRIM(${alias}.transaction_id) <> '' AND EXISTS (
                SELECT 1 FROM transactions finance_dupe
                WHERE finance_dupe.transaction_id = ${alias}.transaction_id AND finance_dupe.id <> ${alias}.id
            )`;
        case "missing_reference":
            return `(${alias}.transaction_id IS NULL OR BTRIM(${alias}.transaction_id) = '') AND ${alias}.type IN ('subscription', 'credit_purchase', 'payout', 'escrow_deposit', 'cohost_payment') AND ${alias}.status IN ('pending', 'completed')`;
        case "sign_anomaly":
            return `(
                (${alias}.type = 'payout' AND ${alias}.amount >= 0)
                OR (${alias}.type IN ('subscription', 'credit_purchase', 'referral_commission', 'cohost_host_earning', 'cohost_referrer_earning', 'escrow_release', 'cohost_refund', 'badge_reward') AND ${alias}.amount < 0)
                OR (${alias}.type IN ('referral_fee', 'platform_fee', 'cohost_platform_fee', 'escrow_deposit', 'cohost_payment') AND ${alias}.amount > 0)
            )`;
        case "split_missing":
            return `${alias}.type = 'subscription' AND ${alias}.status = 'completed' AND NOT EXISTS (
                SELECT 1 FROM revenue_splits finance_split WHERE finance_split.transaction_id = ${alias}.transaction_id
            )`;
        case "split_mismatch":
            return `${alias}.type = 'subscription' AND ${alias}.status = 'completed' AND EXISTS (
                SELECT 1 FROM revenue_splits finance_split
                WHERE finance_split.transaction_id = ${alias}.transaction_id
                AND (finance_split.total_amount <> ${alias}.amount
                    OR finance_split.creator_amount + COALESCE(finance_split.referrer_amount, 0) + COALESCE(finance_split.platform_amount, 0) <> finance_split.total_amount)
            )`;
        case "payout_reference_local":
            return `${alias}.type = 'payout' AND ${alias}.status = 'completed' AND (${alias}.transaction_id IS NULL OR BTRIM(${alias}.transaction_id) = '' OR ${alias}.transaction_id LIKE 'PAYOUT-%')`;
        default:
            return "";
    }
}

function financeEscrowIssueCondition(issue, alias) {
    switch (issue) {
        case "missing_deposit":
            return `${alias}.escrow_status = 'deposited' AND NOT EXISTS (
                SELECT 1 FROM transactions finance_deposit
                WHERE finance_deposit.type = 'escrow_deposit'
                AND finance_deposit.description LIKE 'Escrow deposit for campaign #' || ${alias}.id || ':%'
            )`;
        case "missing_release":
            return `${alias}.escrow_status = 'released' AND NOT EXISTS (
                SELECT 1 FROM transactions finance_release
                WHERE finance_release.type = 'escrow_release'
                AND finance_release.description LIKE 'Campaign sponsorship payout for #' || ${alias}.id || '%'
            )`;
        case "missing_provider_ref":
            return `${alias}.payment_method = 'mpesa' AND ${alias}.escrow_status IN ('deposited', 'released') AND (${alias}.mpesa_transaction_id IS NULL OR BTRIM(${alias}.mpesa_transaction_id) = '')`;
        case "deposit_mismatch":
            return `${alias}.escrow_status = 'deposited' AND COALESCE((
                SELECT SUM(ABS(finance_deposit.amount)) FROM transactions finance_deposit
                WHERE finance_deposit.type = 'escrow_deposit'
                AND finance_deposit.description LIKE 'Escrow deposit for campaign #' || ${alias}.id || ':%'
            ), 0) <> ${alias}.escrow_amount`;
        default:
            return "";
    }
}

function inferFinanceLink(type, reference, description) {
    const ref = String(reference || "");
    const desc = String(description || "");
    let match;

    if (type === "payout") return { kind: "payout", id: null, confidence: "self" };
    if (type === "escrow_deposit") {
        match = desc.match(/campaign #(\d+)/i);
        if (match) return { kind: "campaign", id: Number(match[1]), confidence: "derived" };
    }
    if (type === "escrow_release") {
        match = desc.match(/#(\d+)/);
        if (match) return { kind: "campaign", id: Number(match[1]), confidence: "derived" };
    }
    if (type === "subscription" || type === "referral_fee" || type === "platform_fee") {
        match = desc.match(/subscription(?: payment for ID| #)\s*#?(\d+)/i);
        if (match) return { kind: "subscription", id: Number(match[1]), confidence: "derived" };
    }
    if (type === "cohost_payment" || type === "cohost_refund" || type === "cohost_host_earning" || type === "cohost_referrer_earning" || type === "cohost_platform_fee") {
        match = desc.match(/request #(\d+)/i);
        if (match) return { kind: "cohost_request", id: Number(match[1]), confidence: "derived" };
        match = ref.match(/^CH(?:PAY|MPESA|REF)-(\d+)/i);
        if (match) return { kind: "cohost_request", id: Number(match[1]), confidence: "derived" };
    }
    if (type === "referral_commission") {
        match = desc.match(/from creator #(\d+)/i);
        if (match) return { kind: "account", id: Number(match[1]), confidence: "derived" };
    }
    return { kind: null, id: null, confidence: "none" };
}

function financeSignAnomaly(type, amount) {
    const value = Number(amount);
    if (type === "payout") return value >= 0;
    if (["subscription", "credit_purchase", "referral_commission", "cohost_host_earning", "cohost_referrer_earning", "escrow_release", "cohost_refund", "badge_reward"].includes(type)) return value < 0;
    if (["referral_fee", "platform_fee", "cohost_platform_fee", "escrow_deposit", "cohost_payment"].includes(type)) return value > 0;
    return false;
}

function maskFinancePhone(value) {
    const text = String(value || "");
    if (!text) return null;
    const digits = text.replace(/\D/g, "");
    if (digits.length <= 3) return "Ending 3";
    return `Ending ${digits.slice(-3)}`;
}

function mapFinanceTransaction(row) {
    const meta = financeTypeMeta(row.type);
    return {
        id: row.id,
        type: row.type,
        typeLabel: meta.label,
        category: meta.category,
        cashClass: meta.cashClass,
        expectedDirection: meta.direction,
        direction: Number(row.amount) < 0 ? "debit" : "credit",
        amount: row.amount,
        status: row.status,
        reference: row.transaction_id || null,
        description: row.description || null,
        createdAt: row.created_at || null,
        userId: row.creator_id,
        userName: row.user_name || null,
        userEmail: row.user_email || null,
        related: inferFinanceLink(row.type, row.transaction_id, row.description)
    };
}

async function queryFinancePeriodTotals(from, to) {
    const result = await pool.query(`
        WITH period AS (
            SELECT * FROM transactions
            WHERE created_at >= $1::date AND created_at < ($2::date + INTERVAL '1 day')
        ), totals AS (
            SELECT
                COALESCE(SUM(CASE WHEN status = 'completed' AND amount > 0 AND (type IN ('subscription', 'credit_purchase') OR type = 'reactivation_fee') THEN amount ELSE 0 END), 0) AS external_receipts,
                COUNT(*) FILTER (WHERE status = 'completed' AND amount > 0 AND (type IN ('subscription', 'credit_purchase') OR type = 'reactivation_fee'))::int AS external_receipt_count,
                COALESCE(SUM(CASE WHEN status = 'completed' AND type IN ('platform_fee', 'cohost_platform_fee') THEN ABS(amount) ELSE 0 END), 0) AS platform_fees,
                COUNT(*) FILTER (WHERE status = 'completed' AND type IN ('platform_fee', 'cohost_platform_fee'))::int AS platform_fee_count,
                COALESCE(SUM(CASE WHEN status = 'completed' AND type IN ('subscription', 'referral_commission', 'cohost_host_earning', 'cohost_referrer_earning', 'escrow_release') THEN amount ELSE 0 END), 0) AS creator_earnings,
                COALESCE(SUM(CASE WHEN status = 'completed' AND (type IN ('referral_fee', 'platform_fee', 'cohost_platform_fee') OR (type = 'reactivation_fee' AND amount < 0)) THEN amount ELSE 0 END), 0) AS fee_deductions,
                COALESCE(SUM(CASE WHEN status = 'completed' AND type = 'payout' THEN amount ELSE 0 END), 0) AS completed_payouts_signed,
                COUNT(*) FILTER (WHERE status = 'completed' AND type = 'payout')::int AS completed_payout_count,
                COALESCE(SUM(CASE WHEN status = 'pending' AND type = 'payout' THEN amount ELSE 0 END), 0) AS pending_payouts_signed,
                COUNT(*) FILTER (WHERE status = 'pending' AND type = 'payout')::int AS pending_payout_count,
                COALESCE(SUM(CASE WHEN status = 'failed' AND type = 'payout' THEN amount ELSE 0 END), 0) AS failed_payouts_signed,
                COUNT(*) FILTER (WHERE status = 'failed' AND type = 'payout')::int AS failed_payout_count,
                COALESCE(SUM(CASE WHEN status = 'completed' AND type = 'escrow_deposit' THEN ABS(amount) ELSE 0 END), 0) AS escrow_deposits,
                COUNT(*) FILTER (WHERE status = 'completed' AND type = 'escrow_deposit')::int AS escrow_deposit_count,
                COALESCE(SUM(CASE WHEN status = 'completed' AND type = 'cohost_payment' THEN ABS(amount) ELSE 0 END), 0) AS cohost_payments,
                COUNT(*) FILTER (WHERE status = 'completed' AND type = 'cohost_payment')::int AS cohost_payment_count,
                COALESCE(SUM(CASE WHEN status = 'completed' AND type = 'cohost_refund' THEN amount ELSE 0 END), 0) AS wallet_refunds,
                COUNT(*) FILTER (WHERE status = 'completed' AND type = 'cohost_refund')::int AS wallet_refund_count,
                COALESCE(SUM(CASE WHEN status = 'pending' AND created_at < NOW() - INTERVAL '24 hours' THEN ABS(amount) ELSE 0 END), 0) AS stale_pending_value,
                COUNT(*) FILTER (WHERE status = 'pending' AND created_at < NOW() - INTERVAL '24 hours')::int AS stale_pending_count,
                COALESCE(SUM(CASE WHEN status = 'pending' AND type = 'payout' AND created_at < NOW() - INTERVAL '24 hours' THEN ABS(amount) ELSE 0 END), 0) AS stale_pending_payout_value,
                COUNT(*) FILTER (WHERE status = 'pending' AND type = 'payout' AND created_at < NOW() - INTERVAL '24 hours')::int AS stale_pending_payout_count,
                COUNT(*)::int AS transaction_count,
                (SELECT COUNT(*)::int FROM (
                    SELECT transaction_id FROM period
                    WHERE transaction_id IS NOT NULL AND BTRIM(transaction_id) <> ''
                    GROUP BY transaction_id HAVING COUNT(*) > 1
                ) duplicate_refs) AS duplicate_reference_count
            FROM period
        )
        SELECT
            external_receipts::text AS external_receipts,
            external_receipt_count,
            platform_fees::text AS platform_fees,
            platform_fee_count,
            creator_earnings::text AS creator_earnings,
            fee_deductions::text AS fee_deductions,
            completed_payouts_signed::text AS completed_payouts_signed,
            completed_payout_count,
            ABS(completed_payouts_signed)::text AS payouts_settled,
            pending_payouts_signed::text AS pending_payouts_signed,
            pending_payout_count,
            ABS(pending_payouts_signed)::text AS payouts_pending,
            failed_payouts_signed::text AS failed_payouts_signed,
            failed_payout_count,
            ABS(failed_payouts_signed)::text AS payouts_failed,
            (creator_earnings + fee_deductions + completed_payouts_signed)::numeric(14,2)::text AS creator_payable,
            (creator_earnings + fee_deductions + completed_payouts_signed + pending_payouts_signed)::numeric(14,2)::text AS creator_payable_after_pending,
            escrow_deposits::text AS escrow_deposits,
            escrow_deposit_count,
            cohost_payments::text AS cohost_payments,
            cohost_payment_count,
            wallet_refunds::text AS wallet_refunds,
            wallet_refund_count,
            stale_pending_value::text AS stale_pending_value,
            stale_pending_count,
            stale_pending_payout_value::text AS stale_pending_payout_value,
            stale_pending_payout_count,
            transaction_count,
            duplicate_reference_count
        FROM totals
    `, [from, to]);
    return result.rows[0];
}

async function queryFinanceEscrowPosition() {
    const result = await pool.query(`
        SELECT
            COALESCE(SUM(escrow_amount) FILTER (WHERE escrow_status = 'deposited'), 0)::text AS held,
            COUNT(*) FILTER (WHERE escrow_status = 'deposited')::int AS held_count,
            COALESCE(SUM(escrow_amount) FILTER (WHERE escrow_status = 'released'), 0)::text AS released,
            COUNT(*) FILTER (WHERE escrow_status = 'released')::int AS released_count,
            COALESCE(SUM(escrow_amount) FILTER (WHERE escrow_status = 'refunded'), 0)::text AS refunded,
            COUNT(*) FILTER (WHERE escrow_status = 'refunded')::int AS refunded_count,
            COALESCE(SUM(escrow_amount) FILTER (WHERE escrow_status = 'none'), 0)::text AS none,
            COUNT(*) FILTER (WHERE escrow_status = 'none')::int AS none_count,
            COALESCE(SUM(escrow_amount) FILTER (WHERE escrow_status NOT IN ('none', 'deposited', 'released', 'refunded')), 0)::text AS other,
            COUNT(*) FILTER (WHERE escrow_status NOT IN ('none', 'deposited', 'released', 'refunded'))::int AS other_count,
            COUNT(*)::int AS total_count
        FROM campaigns
    `);
    return result.rows[0];
}

async function queryFinanceCredits() {
    const result = await pool.query(`
        SELECT
            COALESCE(SUM(credits), 0)::text AS outstanding,
            COUNT(*) FILTER (WHERE COALESCE(credits, 0) > 0)::int AS accounts
        FROM users
    `);
    return result.rows[0];
}

async function financeExceptionMetric(sql) {
    const result = await pool.query(sql);
    const row = result.rows[0] || {};
    return {
        count: Number(row.count) || 0,
        amount: row.amount || "0",
        firstAt: row.first_at || null,
        lastAt: row.last_at || null
    };
}

async function queryFinanceExceptionSummary() {
    const definitions = [
        {
            kind: "stale_pending",
            label: "Stale pending transactions",
            severity: "warning",
            description: "Pending transaction rows older than 24 hours.",
            target: "transactions",
            issue: "stale_pending"
        },
        {
            kind: "duplicate_reference",
            label: "Duplicate references",
            severity: "warning",
            description: "Non-empty transaction references shared by more than one row.",
            target: "transactions",
            issue: "duplicate_reference"
        },
        {
            kind: "missing_reference",
            label: "Missing references",
            severity: "warning",
            description: "External receipt, deposit, co-host, or payout rows without a reference.",
            target: "transactions",
            issue: "missing_reference"
        },
        {
            kind: "sign_anomaly",
            label: "Amount sign anomalies",
            severity: "danger",
            description: "Amount signs that contradict the stored transaction type.",
            target: "transactions",
            issue: "sign_anomaly"
        },
        {
            kind: "split_missing",
            label: "Missing subscription splits",
            severity: "warning",
            description: "Completed subscription rows without a revenue split.",
            target: "transactions",
            issue: "split_missing"
        },
        {
            kind: "split_mismatch",
            label: "Subscription split mismatches",
            severity: "danger",
            description: "Revenue split totals or components that do not match the subscription row.",
            target: "transactions",
            issue: "split_mismatch"
        },
        {
            kind: "payout_reference_local",
            label: "Payouts without provider receipts",
            severity: "warning",
            description: "Completed payouts that still have a local reference instead of a provider receipt.",
            target: "transactions",
            issue: "payout_reference_local"
        },
        {
            kind: "escrow_missing_deposit",
            label: "Escrows without linked deposits",
            severity: "danger",
            description: "Campaigns marked deposited without a matching escrow deposit transaction.",
            target: "escrow",
            issue: "missing_deposit"
        },
        {
            kind: "escrow_missing_release",
            label: "Escrows without linked releases",
            severity: "danger",
            description: "Campaigns marked released without a matching escrow release transaction.",
            target: "escrow",
            issue: "missing_release"
        },
        {
            kind: "escrow_deposit_mismatch",
            label: "Escrow deposit mismatches",
            severity: "warning",
            description: "Deposited campaign totals that do not match linked deposit transactions.",
            target: "escrow",
            issue: "deposit_mismatch"
        },
        {
            kind: "escrow_missing_provider_ref",
            label: "Escrows without provider references",
            severity: "warning",
            description: "M-Pesa campaigns without a stored provider reference.",
            target: "escrow",
            issue: "missing_provider_ref"
        }
    ];

    const metrics = await Promise.all([
        financeExceptionMetric(`SELECT COUNT(*)::int AS count, COALESCE(SUM(ABS(amount)), 0)::text AS amount, to_char(MIN(created_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS first_at, to_char(MAX(created_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS last_at FROM transactions WHERE status = 'pending' AND created_at < NOW() - INTERVAL '24 hours'`),
        financeExceptionMetric(`WITH duplicate_refs AS (SELECT transaction_id, SUM(ABS(amount)) AS amount, MIN(created_at) AS first_at, MAX(created_at) AS last_at FROM transactions WHERE transaction_id IS NOT NULL AND BTRIM(transaction_id) <> '' GROUP BY transaction_id HAVING COUNT(*) > 1) SELECT COUNT(*)::int AS count, COALESCE(SUM(amount), 0)::text AS amount, to_char(MIN(first_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS first_at, to_char(MAX(last_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS last_at FROM duplicate_refs`),
        financeExceptionMetric(`SELECT COUNT(*)::int AS count, COALESCE(SUM(ABS(amount)), 0)::text AS amount, to_char(MIN(created_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS first_at, to_char(MAX(created_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS last_at FROM transactions WHERE (transaction_id IS NULL OR BTRIM(transaction_id) = '') AND type IN ('subscription', 'credit_purchase', 'payout', 'escrow_deposit', 'cohost_payment') AND status IN ('pending', 'completed')`),
        financeExceptionMetric(`SELECT COUNT(*)::int AS count, COALESCE(SUM(ABS(amount)), 0)::text AS amount, to_char(MIN(created_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS first_at, to_char(MAX(created_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS last_at FROM transactions WHERE status IN ('pending', 'completed') AND ((type = 'payout' AND amount >= 0) OR (type IN ('subscription', 'credit_purchase', 'referral_commission', 'cohost_host_earning', 'cohost_referrer_earning', 'escrow_release', 'cohost_refund', 'badge_reward') AND amount < 0) OR (type IN ('referral_fee', 'platform_fee', 'cohost_platform_fee', 'escrow_deposit', 'cohost_payment') AND amount > 0))`),
        financeExceptionMetric(`SELECT COUNT(*)::int AS count, COALESCE(SUM(ABS(t.amount)), 0)::text AS amount, to_char(MIN(t.created_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS first_at, to_char(MAX(t.created_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS last_at FROM transactions t WHERE t.type = 'subscription' AND t.status = 'completed' AND NOT EXISTS (SELECT 1 FROM revenue_splits rs WHERE rs.transaction_id = t.transaction_id)`),
        financeExceptionMetric(`SELECT COUNT(*)::int AS count, COALESCE(SUM(ABS(t.amount)), 0)::text AS amount, to_char(MIN(t.created_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS first_at, to_char(MAX(t.created_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS last_at FROM transactions t WHERE t.type = 'subscription' AND t.status = 'completed' AND EXISTS (SELECT 1 FROM revenue_splits rs WHERE rs.transaction_id = t.transaction_id AND (rs.total_amount <> t.amount OR rs.creator_amount + COALESCE(rs.referrer_amount, 0) + COALESCE(rs.platform_amount, 0) <> rs.total_amount))`),
        financeExceptionMetric(`SELECT COUNT(*)::int AS count, COALESCE(SUM(ABS(amount)), 0)::text AS amount, to_char(MIN(created_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS first_at, to_char(MAX(created_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS last_at FROM transactions WHERE type = 'payout' AND status = 'completed' AND (transaction_id IS NULL OR BTRIM(transaction_id) = '' OR transaction_id LIKE 'PAYOUT-%')`),
        financeExceptionMetric(`SELECT COUNT(*)::int AS count, COALESCE(SUM(c.escrow_amount), 0)::text AS amount, to_char(MIN(c.created_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS first_at, to_char(MAX(c.created_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS last_at FROM campaigns c WHERE c.escrow_status = 'deposited' AND NOT EXISTS (SELECT 1 FROM transactions t WHERE t.type = 'escrow_deposit' AND t.description LIKE 'Escrow deposit for campaign #' || c.id || ':%')`),
        financeExceptionMetric(`SELECT COUNT(*)::int AS count, COALESCE(SUM(c.escrow_amount), 0)::text AS amount, to_char(MIN(c.created_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS first_at, to_char(MAX(c.created_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS last_at FROM campaigns c WHERE c.escrow_status = 'released' AND NOT EXISTS (SELECT 1 FROM transactions t WHERE t.type = 'escrow_release' AND t.description LIKE 'Campaign sponsorship payout for #' || c.id || '%')`),
        financeExceptionMetric(`SELECT COUNT(*)::int AS count, COALESCE(SUM(c.escrow_amount), 0)::text AS amount, to_char(MIN(c.created_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS first_at, to_char(MAX(c.created_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS last_at FROM campaigns c WHERE c.escrow_status = 'deposited' AND COALESCE((SELECT SUM(ABS(t.amount)) FROM transactions t WHERE t.type = 'escrow_deposit' AND t.description LIKE 'Escrow deposit for campaign #' || c.id || ':%'), 0) <> c.escrow_amount`),
        financeExceptionMetric(`SELECT COUNT(*)::int AS count, COALESCE(SUM(c.escrow_amount), 0)::text AS amount, to_char(MIN(c.created_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS first_at, to_char(MAX(c.created_at), 'YYYY-MM-DD"T"HH24:MI:SS') AS last_at FROM campaigns c WHERE c.payment_method = 'mpesa' AND c.escrow_status IN ('deposited', 'released') AND (c.mpesa_transaction_id IS NULL OR BTRIM(c.mpesa_transaction_id) = '')`)
    ]);

    const items = definitions.map((definition, index) => ({ ...definition, ...metrics[index] }));
    return {
        generatedAt: new Date().toISOString(),
        totalIssues: items.reduce((total, item) => total + item.count, 0),
        items,
        providerSettlementAvailable: false,
        limitations: FINANCE_KNOWN_LIMITATIONS
    };
}

function buildFinanceTransactionFilters(query) {
    const range = parseFinanceDateRange(query, 30);
    if (range.error) return { error: range.error };

    const q = typeof query.q === "string" ? query.q.trim().slice(0, 120) : "";
    const flow = typeof query.flow === "string" ? query.flow : "all";
    const type = typeof query.type === "string" ? query.type : "all";
    const status = typeof query.status === "string" ? query.status : "all";
    const direction = typeof query.direction === "string" ? query.direction : "all";
    const issue = typeof query.issue === "string" ? query.issue : "all";
    const userId = query.user_id === undefined || query.user_id === "" ? null : parseFinanceId(query.user_id);
    const minAmount = parseFinanceAmount(query.min_amount, "min_amount");
    const maxAmount = parseFinanceAmount(query.max_amount, "max_amount");
    const limit = parseBoundedInt(query.limit, 25, 1, 100);
    const offset = parseBoundedInt(query.offset, 0, 0, 1000000);
    const sort = typeof query.sort === "string" ? query.sort : "created_at";
    const order = typeof query.order === "string" ? query.order.toLowerCase() : "desc";

    if (minAmount.error) return { error: minAmount.error };
    if (maxAmount.error) return { error: maxAmount.error };
    if (minAmount.value && maxAmount.value && Number(minAmount.value) > Number(maxAmount.value)) {
        return { error: "min_amount must be less than or equal to max_amount" };
    }
    if (flow !== "all" && !FINANCE_FLOWS[flow]) return { error: "Invalid flow filter" };
    if (type !== "all" && !FINANCE_TYPE_VALUES.includes(type)) return { error: "Invalid transaction type filter" };
    if (status !== "all" && !FINANCE_STATUS_VALUES.includes(status)) return { error: "Invalid status filter" };
    if (direction !== "all" && !["credit", "debit"].includes(direction)) return { error: "Invalid direction filter" };
    if (issue !== "all" && !FINANCE_TRANSACTION_ISSUE_VALUES.includes(issue)) return { error: "Invalid issue filter" };
    if (query.user_id !== undefined && query.user_id !== "" && !userId) return { error: "Invalid user_id" };
    if (limit === null) return { error: "Limit must be between 1 and 100" };
    if (offset === null) return { error: "Offset is invalid" };
    if (!["created_at", "amount", "id", "type", "status"].includes(sort)) return { error: "Invalid sort field" };
    if (!["asc", "desc"].includes(order)) return { error: "Invalid sort order" };

    const where = ["t.created_at >= $1::date", "t.created_at < ($2::date + INTERVAL '1 day')"];
    const params = [range.from, range.to];

    if (q) {
        const escaped = escapeLikeValue(q);
        const idParam = params.length + 1;
        const likeParam = params.length + 2;
        params.push(q, `%${escaped}%`, `%${escaped}%`, `%${escaped}%`);
        where.push(`(t.id::text = $${idParam} OR t.transaction_id ILIKE $${likeParam} OR t.description ILIKE $${likeParam + 1} OR u.name ILIKE $${likeParam + 2} OR u.email ILIKE $${likeParam + 2})`);
    }
    if (flow !== "all") where.push(financeFlowCondition(flow, "t"));
    if (type !== "all") {
        params.push(type);
        where.push(`t.type = $${params.length}`);
    }
    if (status !== "all") {
        params.push(status);
        where.push(`t.status = $${params.length}`);
    }
    if (direction !== "all") {
        where.push(direction === "credit" ? "t.amount > 0" : "t.amount < 0");
    }
    if (issue !== "all") where.push(financeIssueCondition(issue, "t"));
    if (userId) {
        params.push(userId);
        where.push(`t.creator_id = $${params.length}`);
    }
    if (minAmount.value) {
        params.push(minAmount.value);
        where.push(`ABS(t.amount) >= $${params.length}::numeric`);
    }
    if (maxAmount.value) {
        params.push(maxAmount.value);
        where.push(`ABS(t.amount) <= $${params.length}::numeric`);
    }

    const sortExpressions = {
        created_at: "t.created_at",
        amount: "ABS(t.amount)",
        id: "t.id",
        type: "t.type",
        status: "t.status"
    };
    const directionSql = order === "asc" ? "ASC" : "DESC";

    return {
        range,
        q,
        flow,
        type,
        status,
        direction,
        issue,
        userId,
        minAmount: minAmount.value,
        maxAmount: maxAmount.value,
        limit,
        offset,
        sort,
        order,
        whereSql: `WHERE ${where.join(" AND ")}`,
        params,
        orderSql: `ORDER BY ${sortExpressions[sort]} ${directionSql} NULLS LAST, t.id ${directionSql}`
    };
}

async function queryFinanceTransactions(filters) {
    const dataParams = [...filters.params, filters.limit, filters.offset];
    const result = await pool.query(`
        SELECT
            t.id, t.creator_id, t.type, t.amount::text AS amount, t.status, t.transaction_id,
            t.description, to_char(t.created_at, 'YYYY-MM-DD"T"HH24:MI:SS') AS created_at,
            u.name AS user_name, u.email AS user_email,
            COUNT(*) OVER()::int AS total_count,
            COALESCE(SUM(t.amount) OVER(), 0)::text AS total_signed_amount,
            COALESCE(SUM(CASE WHEN t.amount > 0 THEN t.amount ELSE 0 END) OVER(), 0)::text AS total_credit,
            COALESCE(SUM(CASE WHEN t.amount < 0 THEN t.amount ELSE 0 END) OVER(), 0)::text AS total_debit
        FROM transactions t
        LEFT JOIN users u ON u.id = t.creator_id
        ${filters.whereSql}
        ${filters.orderSql}
        LIMIT $${filters.params.length + 1} OFFSET $${filters.params.length + 2}
    `, dataParams);
    return result.rows;
}

function buildFinancePayoutFilters(query) {
    const range = parseFinanceDateRange(query, 30);
    if (range.error) return { error: range.error };

    const q = typeof query.q === "string" ? query.q.trim().slice(0, 120) : "";
    const status = typeof query.status === "string" ? query.status : "all";
    const issue = typeof query.issue === "string" ? query.issue : "all";
    const limit = parseBoundedInt(query.limit, 25, 1, 100);
    const offset = parseBoundedInt(query.offset, 0, 0, 1000000);
    const sort = typeof query.sort === "string" ? query.sort : "created_at";
    const order = typeof query.order === "string" ? query.order.toLowerCase() : "desc";

    if (status !== "all" && !FINANCE_STATUS_VALUES.includes(status)) return { error: "Invalid status filter" };
    if (issue !== "all" && !FINANCE_PAYOUT_ISSUES.includes(issue)) return { error: "Invalid issue filter" };
    if (limit === null) return { error: "Limit must be between 1 and 100" };
    if (offset === null) return { error: "Offset is invalid" };
    if (!["created_at", "amount", "id"].includes(sort)) return { error: "Invalid sort field" };
    if (!["asc", "desc"].includes(order)) return { error: "Invalid sort order" };

    const where = ["t.type = 'payout'", "t.created_at >= $1::date", "t.created_at < ($2::date + INTERVAL '1 day')"];
    const params = [range.from, range.to];

    if (q) {
        const escaped = escapeLikeValue(q);
        const idParam = params.length + 1;
        const likeParam = params.length + 2;
        params.push(q, `%${escaped}%`, `%${escaped}%`, `%${escaped}%`);
        where.push(`(t.id::text = $${idParam} OR t.transaction_id ILIKE $${likeParam} OR t.description ILIKE $${likeParam + 1} OR u.name ILIKE $${likeParam + 2} OR u.email ILIKE $${likeParam + 2})`);
    }
    if (status !== "all") {
        params.push(status);
        where.push(`t.status = $${params.length}`);
    }
    if (issue !== "all") where.push(financeIssueCondition(issue, "t"));

    const sortExpressions = { created_at: "t.created_at", amount: "ABS(t.amount)", id: "t.id" };
    const directionSql = order === "asc" ? "ASC" : "DESC";
    return {
        range,
        q,
        status,
        issue,
        limit,
        offset,
        sort,
        order,
        whereSql: `WHERE ${where.join(" AND ")}`,
        params,
        orderSql: `ORDER BY ${sortExpressions[sort]} ${directionSql} NULLS LAST, t.id ${directionSql}`
    };
}

async function queryFinancePayouts(filters) {
    const dataParams = [...filters.params, filters.limit, filters.offset];
    const result = await pool.query(`
        SELECT
            t.id, t.creator_id, t.type, t.amount::text AS amount, t.status, t.transaction_id,
            t.description, to_char(t.created_at, 'YYYY-MM-DD"T"HH24:MI:SS') AS created_at,
            u.name AS user_name, u.email AS user_email,
            ps.payment_method, ps.payout_threshold::text AS payout_threshold, ps.mpesa_phone,
            EXTRACT(EPOCH FROM (NOW() - t.created_at)) / 3600 AS age_hours,
            COUNT(*) OVER()::int AS total_count
        FROM transactions t
        LEFT JOIN users u ON u.id = t.creator_id
        LEFT JOIN payout_settings ps ON ps.creator_id = t.creator_id
        ${filters.whereSql}
        ${filters.orderSql}
        LIMIT $${filters.params.length + 1} OFFSET $${filters.params.length + 2}
    `, dataParams);
    return result.rows;
}

function buildFinanceEscrowFilters(query) {
    const range = parseFinanceDateRange(query, 90);
    if (range.error) return { error: range.error };

    const q = typeof query.q === "string" ? query.q.trim().slice(0, 120) : "";
    const escrowStatus = typeof query.escrow_status === "string" ? query.escrow_status : "all";
    const campaignStatus = typeof query.status === "string" ? query.status : "all";
    const issue = typeof query.issue === "string" ? query.issue : "all";
    const limit = parseBoundedInt(query.limit, 25, 1, 100);
    const offset = parseBoundedInt(query.offset, 0, 0, 1000000);
    const sort = typeof query.sort === "string" ? query.sort : "created_at";
    const order = typeof query.order === "string" ? query.order.toLowerCase() : "desc";
    const allowedEscrowStatuses = ["all", "none", "deposited", "released", "refunded", "pending_deposit", "deposit_failed"];

    if (!allowedEscrowStatuses.includes(escrowStatus)) return { error: "Invalid escrow status filter" };
    if (campaignStatus !== "all" && !["open", "in_progress", "completed", "cancelled"].includes(campaignStatus)) return { error: "Invalid campaign status filter" };
    if (issue !== "all" && !FINANCE_ESCROW_ISSUE_VALUES.includes(issue)) return { error: "Invalid issue filter" };
    if (limit === null) return { error: "Limit must be between 1 and 100" };
    if (offset === null) return { error: "Offset is invalid" };
    if (!["created_at", "budget", "escrow_amount", "id"].includes(sort)) return { error: "Invalid sort field" };
    if (!["asc", "desc"].includes(order)) return { error: "Invalid sort order" };

    const where = ["c.created_at >= $1::date", "c.created_at < ($2::date + INTERVAL '1 day')"];
    const params = [range.from, range.to];

    if (q) {
        const escaped = escapeLikeValue(q);
        const idParam = params.length + 1;
        const likeParam = params.length + 2;
        params.push(q, `%${escaped}%`, `%${escaped}%`, `%${escaped}%`);
        where.push(`(c.id::text = $${idParam} OR c.title ILIKE $${likeParam} OR u.name ILIKE $${likeParam + 1} OR cu.name ILIKE $${likeParam + 2})`);
    }
    if (escrowStatus !== "all") {
        params.push(escrowStatus);
        where.push(`c.escrow_status = $${params.length}`);
    }
    if (campaignStatus !== "all") {
        params.push(campaignStatus);
        where.push(`c.status = $${params.length}`);
    }
    if (issue !== "all") where.push(financeEscrowIssueCondition(issue, "c"));

    const sortExpressions = { created_at: "c.created_at", budget: "c.budget", escrow_amount: "c.escrow_amount", id: "c.id" };
    const directionSql = order === "asc" ? "ASC" : "DESC";
    return {
        range,
        q,
        escrowStatus,
        campaignStatus,
        issue,
        limit,
        offset,
        sort,
        order,
        whereSql: `WHERE ${where.join(" AND ")}`,
        params,
        orderSql: `ORDER BY ${sortExpressions[sort]} ${directionSql} NULLS LAST, c.id ${directionSql}`
    };
}

function financeEscrowFlags(row) {
    const flags = [];
    if (row.escrow_status === "deposited" && Number(row.deposit_count) === 0) {
        flags.push({ code: "missing_deposit", message: "No escrow deposit transaction is linked to this campaign." });
    }
    if (row.escrow_status === "released" && Number(row.release_count) === 0) {
        flags.push({ code: "missing_release", message: "No escrow release transaction is linked to this campaign." });
    }
    if (row.payment_method === "mpesa" && ["deposited", "released"].includes(row.escrow_status) && !row.mpesa_transaction_id) {
        flags.push({ code: "missing_provider_ref", message: "M-Pesa funding has no stored provider reference." });
    }
    if (row.escrow_status === "deposited" && Number(row.deposit_count) > 0 && Number(row.deposit_amount) !== Number(row.escrow_amount)) {
        flags.push({ code: "deposit_mismatch", message: "Linked deposit total does not match the campaign escrow amount." });
    }
    if (row.status === "completed" && row.escrow_status !== "released") {
        flags.push({ code: "completed_not_released", message: "Campaign is completed but escrow is not marked released." });
    }
    if (row.status === "cancelled" && row.escrow_status === "deposited") {
        flags.push({ code: "cancelled_escrow_held", message: "Campaign is cancelled while escrow is still marked deposited." });
    }
    return flags;
}

function mapFinanceEscrow(row) {
    return {
        id: row.id,
        title: row.title,
        businessId: row.business_id,
        businessName: row.business_name || null,
        budget: row.budget === null || row.budget === undefined ? null : String(row.budget),
        escrowAmount: row.escrow_amount === null || row.escrow_amount === undefined ? "0" : String(row.escrow_amount),
        escrowStatus: row.escrow_status || "none",
        campaignStatus: row.status,
        paymentMethod: row.payment_method || null,
        reference: row.mpesa_transaction_id || null,
        createdAt: row.created_at || null,
        deadline: row.deadline || null,
        selectedProposalId: row.selected_proposal_id || null,
        creatorId: row.creator_id || null,
        creatorName: row.creator_name || null,
        proposalStatus: row.proposal_status || null,
        depositCount: Number(row.deposit_count) || 0,
        depositAmount: row.deposit_amount || "0",
        releaseCount: Number(row.release_count) || 0,
        releaseAmount: row.release_amount || "0",
        lastActivityAt: row.last_activity_at || null,
        flags: financeEscrowFlags(row)
    };
}

async function queryFinanceEscrows(filters) {
    const dataParams = [...filters.params, filters.limit, filters.offset];
    const result = await pool.query(`
        SELECT
            c.id, c.business_id, c.title, c.budget, c.escrow_amount, c.escrow_status, c.status,
            c.payment_method, c.mpesa_transaction_id, c.selected_proposal_id,
            to_char(c.created_at, 'YYYY-MM-DD"T"HH24:MI:SS') AS created_at,
            to_char(c.deadline, 'YYYY-MM-DD"T"HH24:MI:SS') AS deadline,
            u.name AS business_name,
            cp.creator_id, cp.status AS proposal_status, cu.name AS creator_name,
            COALESCE(rel.deposit_count, 0)::int AS deposit_count,
            COALESCE(rel.deposit_amount, 0)::text AS deposit_amount,
            COALESCE(rel.release_count, 0)::int AS release_count,
            COALESCE(rel.release_amount, 0)::text AS release_amount,
            to_char(rel.last_activity_at, 'YYYY-MM-DD"T"HH24:MI:SS') AS last_activity_at,
            COUNT(*) OVER()::int AS total_count
        FROM campaigns c
        LEFT JOIN users u ON u.id = c.business_id
        LEFT JOIN campaign_proposals cp ON cp.id = c.selected_proposal_id
        LEFT JOIN users cu ON cu.id = cp.creator_id
        LEFT JOIN LATERAL (
            SELECT
                COUNT(*) FILTER (WHERE t.type = 'escrow_deposit')::int AS deposit_count,
                COALESCE(SUM(ABS(t.amount)) FILTER (WHERE t.type = 'escrow_deposit'), 0) AS deposit_amount,
                COUNT(*) FILTER (WHERE t.type = 'escrow_release')::int AS release_count,
                COALESCE(SUM(t.amount) FILTER (WHERE t.type = 'escrow_release'), 0) AS release_amount,
                MAX(t.created_at) AS last_activity_at
            FROM transactions t
            WHERE t.description LIKE 'Escrow deposit for campaign #' || c.id || ':%'
               OR t.description LIKE 'Campaign sponsorship payout for #' || c.id || '%'
        ) rel ON TRUE
        ${filters.whereSql}
        ${filters.orderSql}
        LIMIT $${filters.params.length + 1} OFFSET $${filters.params.length + 2}
    `, dataParams);
    return result.rows;
}

async function queryFinanceAudit(limit, offset) {
    const result = await pool.query(`
        SELECT
            a.id, a.action, a.target_type, a.target_id, a.reason, a.after_state, a.request_id,
            to_char(a.created_at, 'YYYY-MM-DD"T"HH24:MI:SS') AS created_at,
            u.name AS actor_name,
            COUNT(*) OVER()::int AS total_count
        FROM admin_audit_log a
        LEFT JOIN users u ON u.id = a.actor_id
        WHERE a.action LIKE 'finance.%'
        ORDER BY a.created_at DESC, a.id DESC
        LIMIT $1 OFFSET $2
    `, [limit, offset]);
    return result.rows;
}

async function writeFinanceAudit(req, action, targetType, targetId, reason, afterState) {
    await pool.query(`
        INSERT INTO admin_audit_log (actor_id, action, target_type, target_id, reason, after_state, request_id)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
    `, [req.staff.id, action, targetType, targetId, reason, JSON.stringify(afterState || {}), getRequestId(req)]);
}

function csvEscape(value) {
    const text = value === null || value === undefined ? "" : String(value);
    const safe = /^[=+\-@]/.test(text) ? `'${text}` : text;
    return `"${safe.replace(/"/g, '""')}"`;
}

function csvNumber(value) {
    const numeric = Number(value);
    return Number.isFinite(numeric) ? numeric.toFixed(2) : "0.00";
}

function sendFinanceCsv(res, filename, headers, rows, numericColumns) {
    const numericSet = new Set(numericColumns || []);
    const lines = [
        headers.map(csvEscape).join(","),
        ...rows.map((row) => row.map((cell, index) => (numericSet.has(index) ? csvNumber(cell) : csvEscape(cell))).join(","))
    ];
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
    res.send(lines.join("\n"));
}

async function queryFinancePayoutBalance(creatorId) {
    const result = await pool.query(`
        SELECT
            COALESCE(SUM(CASE WHEN status = 'completed' AND type IN ('subscription', 'referral_commission', 'cohost_host_earning', 'cohost_referrer_earning', 'escrow_release') THEN amount ELSE 0 END), 0)::text AS earnings,
            COALESCE(SUM(CASE WHEN status = 'completed' AND (type IN ('referral_fee', 'platform_fee', 'cohost_platform_fee') OR (type = 'reactivation_fee' AND amount < 0)) THEN amount ELSE 0 END), 0)::text AS fee_deductions,
            COALESCE(SUM(CASE WHEN status = 'completed' AND type = 'payout' THEN amount ELSE 0 END), 0)::text AS completed_payouts,
            COALESCE(SUM(CASE WHEN status = 'pending' AND type = 'payout' THEN amount ELSE 0 END), 0)::text AS pending_payouts,
            (COALESCE(SUM(CASE WHEN status = 'completed' AND type IN ('subscription', 'referral_commission', 'cohost_host_earning', 'cohost_referrer_earning', 'escrow_release') THEN amount ELSE 0 END), 0)
             + COALESCE(SUM(CASE WHEN status = 'completed' AND (type IN ('referral_fee', 'platform_fee', 'cohost_platform_fee') OR (type = 'reactivation_fee' AND amount < 0)) THEN amount ELSE 0 END), 0)
             + COALESCE(SUM(CASE WHEN status = 'completed' AND type = 'payout' THEN amount ELSE 0 END), 0))::numeric(14,2)::text AS payable,
            (COALESCE(SUM(CASE WHEN status = 'completed' AND type IN ('subscription', 'referral_commission', 'cohost_host_earning', 'cohost_referrer_earning', 'escrow_release') THEN amount ELSE 0 END), 0)
             + COALESCE(SUM(CASE WHEN status = 'completed' AND (type IN ('referral_fee', 'platform_fee', 'cohost_platform_fee') OR (type = 'reactivation_fee' AND amount < 0)) THEN amount ELSE 0 END), 0)
             + COALESCE(SUM(CASE WHEN status = 'completed' AND type = 'payout' THEN amount ELSE 0 END), 0)
             + COALESCE(SUM(CASE WHEN status = 'pending' AND type = 'payout' THEN amount ELSE 0 END), 0))::numeric(14,2)::text AS payable_after_pending
        FROM transactions
        WHERE creator_id = $1
    `, [creatorId]);
    return result.rows[0];
}

async function loadFinanceTransactionDetail(id) {
    const result = await pool.query(`
        SELECT
            t.id, t.creator_id, t.type, t.amount::text AS amount, t.status, t.transaction_id,
            t.description, to_char(t.created_at, 'YYYY-MM-DD"T"HH24:MI:SS') AS created_at,
            (t.status = 'pending' AND t.created_at < NOW() - INTERVAL '24 hours') AS is_stale,
            u.name AS user_name, u.email AS user_email
        FROM transactions t
        LEFT JOIN users u ON u.id = t.creator_id
        WHERE t.id = $1
    `, [id]);
    if (result.rowCount === 0) return null;

    const row = result.rows[0];
    const transaction = mapFinanceTransaction(row);
    const link = transaction.related;
    const flags = [];
    const limitations = [...FINANCE_KNOWN_LIMITATIONS];
    let related = { kind: link.kind, id: link.id, confidence: link.confidence, record: null };
    let allocations = [];
    let linkedTransactions = [];

    if (row.is_stale) {
        flags.push({ code: "stale_pending", message: "Pending for more than 24 hours." });
    }
    if (["subscription", "credit_purchase", "payout", "escrow_deposit", "cohost_payment"].includes(transaction.type) && !transaction.reference) {
        flags.push({ code: "missing_reference", message: "No reference is stored for this movement." });
    }
    if (financeSignAnomaly(transaction.type, transaction.amount)) {
        flags.push({ code: "sign_anomaly", message: "The amount sign contradicts the transaction type." });
    }
    if (transaction.reference) {
        const duplicate = await pool.query(
            "SELECT COUNT(*)::int AS count FROM transactions WHERE transaction_id = $1 AND id <> $2",
            [transaction.reference, transaction.id]
        );
        if (Number(duplicate.rows[0].count) > 0) {
            flags.push({ code: "duplicate_reference", message: `This reference appears on ${duplicate.rows[0].count} other transaction row(s).` });
        }
    }
    if (transaction.type === "payout" && transaction.status === "completed" && /^PAYOUT-/.test(transaction.reference || "")) {
        flags.push({ code: "payout_reference_local", message: "Completed payout still has a local reference instead of a provider receipt." });
    }

    if (link.kind === "subscription") {
        const subscription = await pool.query(`
            SELECT s.id, s.user_id, s.creator_id, s.plan, s.amount::text AS amount,
                   s.payment_method, s.mpesa_transaction_id, s.payment_status,
                   to_char(s.start_date, 'YYYY-MM-DD') AS start_date,
                   to_char(s.end_date, 'YYYY-MM-DD') AS end_date,
                   cu.name AS creator_name, uu.name AS subscriber_name
            FROM subscriptions s
            LEFT JOIN users cu ON cu.id = s.creator_id
            LEFT JOIN users uu ON uu.id = s.user_id
            WHERE s.id = $1
        `, [link.id]);
        if (subscription.rowCount === 0) {
            flags.push({ code: "missing_subscription", message: "The inferred subscription record does not exist." });
        } else {
            related.record = subscription.rows[0];
        }
        const splitResult = await pool.query(`
            SELECT id, total_amount::text, creator_amount::text, referrer_amount::text,
                   platform_amount::text, referrer_tier, referrer_active, active_referral_count,
                   to_char(created_at, 'YYYY-MM-DD"T"HH24:MI:SS') AS created_at
            FROM revenue_splits
            WHERE transaction_id = $1 OR subscription_id = $2
            ORDER BY id
        `, [transaction.reference, link.id]);
        allocations = splitResult.rows;
        if (transaction.status === "completed" && allocations.length === 0) {
            flags.push({ code: "split_missing", message: "No revenue split is linked to this completed subscription." });
        }
    }

    if (link.kind === "cohost_request") {
        const request = await pool.query(`
            SELECT r.id, r.guest_id, r.host_id, r.status, r.price::text AS price,
                   r.payment_method, r.payment_status, r.mpesa_transaction_id,
                   g.name AS guest_name, h.name AS host_name
            FROM cohost_requests r
            LEFT JOIN users g ON g.id = r.guest_id
            LEFT JOIN users h ON h.id = r.host_id
            WHERE r.id = $1
        `, [link.id]);
        if (request.rowCount === 0) {
            flags.push({ code: "missing_cohost_request", message: "The inferred co-host request does not exist." });
        } else {
            related.record = request.rows[0];
        }
        const cohostPayments = await pool.query(`
            SELECT id, creator_id, type, amount::text AS amount, status, transaction_id,
                   description, to_char(created_at, 'YYYY-MM-DD"T"HH24:MI:SS') AS created_at
            FROM transactions
            WHERE (transaction_id IN ($1, 'CH-' || $1, 'CHR-' || $1, 'CHPF-' || $1)
                   OR description ILIKE '%request #' || $2 || '%')
            ORDER BY created_at DESC, id DESC
        `, [transaction.reference || "", link.id]);
        linkedTransactions = cohostPayments.rows;
        if (linkedTransactions.length === 0) {
            flags.push({ code: "missing_cohost_link", message: "No co-host transaction rows are linked to this request." });
        }
    }

    if (link.kind === "campaign") {
        const campaign = await pool.query(`
            SELECT c.id, c.business_id, c.title, c.budget::text AS budget, c.escrow_amount::text AS escrow_amount,
                   c.escrow_status, c.status, c.payment_method, c.mpesa_transaction_id,
                   to_char(c.created_at, 'YYYY-MM-DD"T"HH24:MI:SS') AS created_at,
                   u.name AS business_name, cp.creator_id, cp.status AS proposal_status, cu.name AS creator_name
            FROM campaigns c
            LEFT JOIN users u ON u.id = c.business_id
            LEFT JOIN campaign_proposals cp ON cp.id = c.selected_proposal_id
            LEFT JOIN users cu ON cu.id = cp.creator_id
            WHERE c.id = $1
        `, [link.id]);
        if (campaign.rowCount === 0) {
            flags.push({ code: "missing_campaign", message: "The inferred campaign record does not exist." });
        } else {
            related.record = campaign.rows[0];
        }
        const campaignTransactions = await pool.query(`
            SELECT id, creator_id, type, amount::text AS amount, status, transaction_id,
                   description, to_char(created_at, 'YYYY-MM-DD"T"HH24:MI:SS') AS created_at
            FROM transactions
            WHERE (type = 'escrow_deposit' AND description LIKE 'Escrow deposit for campaign #' || $1 || ':%')
               OR (type = 'escrow_release' AND description LIKE 'Campaign sponsorship payout for #' || $1 || '%')
            ORDER BY created_at DESC, id DESC
        `, [link.id]);
        linkedTransactions = campaignTransactions.rows;
        if (linkedTransactions.length === 0) {
            flags.push({ code: "missing_campaign_link", message: "No escrow transaction rows are linked to this campaign." });
        }
    }

    if (transaction.type === "payout") {
        const settings = await pool.query(`
            SELECT payment_method, payout_threshold::text AS payout_threshold,
                   email_notifications, mpesa_phone
            FROM payout_settings WHERE creator_id = $1
        `, [transaction.userId]);
        const recent = await pool.query(`
            SELECT id, type, amount::text AS amount, status, transaction_id,
                   description, to_char(created_at, 'YYYY-MM-DD"T"HH24:MI:SS') AS created_at
            FROM transactions
            WHERE creator_id = $1 AND type = 'payout'
            ORDER BY created_at DESC, id DESC
            LIMIT 10
        `, [transaction.userId]);
        const balance = await queryFinancePayoutBalance(transaction.userId);
        related.record = {
            settings: settings.rows[0] ? {
                paymentMethod: settings.rows[0].payment_method,
                payoutThreshold: settings.rows[0].payout_threshold,
                emailNotifications: settings.rows[0].email_notifications,
                maskedPhone: maskFinancePhone(settings.rows[0].mpesa_phone)
            } : null,
            recentPayouts: recent.rows,
            balance: {
                earnings: balance.earnings,
                feeDeductions: balance.fee_deductions,
                completedPayouts: balance.completed_payouts,
                pendingPayouts: balance.pending_payouts,
                payable: balance.payable,
                payableAfterPending: balance.payable_after_pending
            }
        };
    }

    if (link.kind === "account") {
        const account = await pool.query(
            "SELECT id, name, email, role, account_type, account_status FROM users WHERE id = $1",
            [link.id]
        );
        related.record = account.rows[0] || null;
    }

    return {
        transaction,
        account: {
            id: row.creator_id,
            name: row.user_name || null,
            email: row.user_email || null
        },
        related,
        allocations,
        linkedTransactions,
        flags,
        limitations
    };
}

function financePagination(total, limit, offset) {
    const safeTotal = Number(total) || 0;
    return {
        limit,
        offset,
        total: safeTotal,
        page: Math.floor(offset / limit) + 1,
        pages: safeTotal === 0 ? 0 : Math.ceil(safeTotal / limit)
    };
}

function mapFinancePayout(row) {
    return {
        id: row.id,
        creator: {
            id: row.creator_id,
            name: row.user_name || null,
            email: row.user_email || null
        },
        amount: row.amount,
        status: row.status,
        reference: row.transaction_id || null,
        description: row.description || null,
        createdAt: row.created_at || null,
        ageHours: row.age_hours === null || row.age_hours === undefined ? null : Number(row.age_hours),
        currentMethod: row.payment_method || null,
        maskedDestination: maskFinancePhone(row.mpesa_phone),
        payoutThreshold: row.payout_threshold || null
    };
}

function mapFinanceAuditRow(row) {
    return {
        id: row.id,
        action: row.action,
        targetType: row.target_type,
        targetId: row.target_id,
        reason: row.reason || null,
        afterState: row.after_state || null,
        requestId: row.request_id || null,
        createdAt: row.created_at || null,
        actorName: row.actor_name || null
    };
}

app.get("/api/admin/finance/summary", authenticateToken, requirePermission("finance.read"), async (req, res) => {
    const range = parseFinanceDateRange(req.query, 30);
    if (range.error) {
        return res.status(400).json({ error: range.error });
    }

    try {
        const [totals, escrow, credits, exceptions] = await Promise.all([
            queryFinancePeriodTotals(range.from, range.to),
            queryFinanceEscrowPosition(),
            queryFinanceCredits(),
            queryFinanceExceptionSummary()
        ]);

        res.json({
            meta: {
                currency: FINANCE_CURRENCY,
                timezone: FINANCE_TIMEZONE_NOTE,
                from: range.from,
                to: range.to,
                days: range.days,
                generatedAt: new Date().toISOString(),
                provisional: true,
                reconciled: false,
                definitionsVersion: "stage1-legacy-v1",
                definitions: FINANCE_DEFINITIONS,
                limitations: FINANCE_KNOWN_LIMITATIONS
            },
            metrics: {
                externalReceipts: {
                    value: totals.external_receipts,
                    count: totals.external_receipt_count
                },
                platformFees: {
                    value: totals.platform_fees,
                    count: totals.platform_fee_count
                },
                creatorPayable: {
                    value: totals.creator_payable,
                    afterPending: totals.creator_payable_after_pending,
                    earnings: totals.creator_earnings,
                    feeDeductions: totals.fee_deductions,
                    completedPayouts: totals.payouts_settled,
                    pendingPayouts: totals.payouts_pending
                },
                payouts: {
                    settled: totals.payouts_settled,
                    pending: totals.payouts_pending,
                    failed: totals.payouts_failed,
                    completedCount: totals.completed_payout_count,
                    pendingCount: totals.pending_payout_count,
                    failedCount: totals.failed_payout_count,
                    staleValue: totals.stale_pending_payout_value,
                    staleCount: totals.stale_pending_payout_count
                },
                escrow: {
                    held: escrow.held,
                    heldCount: escrow.held_count,
                    released: escrow.released,
                    releasedCount: escrow.released_count,
                    refunded: escrow.refunded,
                    refundedCount: escrow.refunded_count,
                    none: escrow.none,
                    noneCount: escrow.none_count,
                    other: escrow.other,
                    otherCount: escrow.other_count
                },
                funding: {
                    escrowDeposits: totals.escrow_deposits,
                    escrowDepositCount: totals.escrow_deposit_count,
                    cohostPayments: totals.cohost_payments,
                    cohostPaymentCount: totals.cohost_payment_count,
                    walletRefunds: totals.wallet_refunds,
                    walletRefundCount: totals.wallet_refund_count
                },
                credits: {
                    outstanding: credits.outstanding,
                    accounts: credits.accounts
                },
                exceptions: {
                    total: exceptions.totalIssues,
                    items: exceptions.items
                }
            },
            context: {
                transactionCount: totals.transaction_count,
                duplicateReferenceCount: totals.duplicate_reference_count
            }
        });
    } catch (error) {
        console.error("Admin finance summary error:", error);
        res.status(500).json({ error: "Failed to load finance summary" });
    }
});

app.get("/api/admin/finance/reports", authenticateToken, requirePermission("finance.read"), async (req, res) => {
    const range = parseFinanceDateRange(req.query, 30);
    if (range.error) {
        return res.status(400).json({ error: range.error });
    }
    const group = req.query.group === "month" ? "month" : "day";

    try {
        const totals = await queryFinancePeriodTotals(range.from, range.to);
        const bucketsResult = await pool.query(`
            WITH period AS (
                SELECT * FROM transactions
                WHERE created_at >= $1::date AND created_at < ($2::date + INTERVAL '1 day')
            )
            SELECT
                to_char(date_trunc($3::text, created_at), CASE WHEN $3::text = 'month' THEN 'YYYY-MM' ELSE 'YYYY-MM-DD' END) AS period,
                COALESCE(SUM(CASE WHEN status = 'completed' AND amount > 0 AND (type IN ('subscription', 'credit_purchase') OR type = 'reactivation_fee') THEN amount ELSE 0 END), 0)::text AS external_receipts,
                COALESCE(SUM(CASE WHEN status = 'completed' AND type IN ('platform_fee', 'cohost_platform_fee') THEN ABS(amount) ELSE 0 END), 0)::text AS platform_fees,
                COALESCE(SUM(CASE WHEN status = 'completed' AND type IN ('subscription', 'referral_commission', 'cohost_host_earning', 'cohost_referrer_earning', 'escrow_release') THEN amount ELSE 0 END), 0)::text AS creator_earnings,
            COALESCE(SUM(CASE WHEN status = 'completed' AND (type IN ('referral_fee', 'platform_fee', 'cohost_platform_fee') OR (type = 'reactivation_fee' AND amount < 0)) THEN amount ELSE 0 END), 0)::text AS fee_deductions,
                ABS(COALESCE(SUM(CASE WHEN status = 'completed' AND type = 'payout' THEN amount ELSE 0 END), 0))::text AS payouts_settled,
                COALESCE(SUM(CASE WHEN status = 'completed' AND type = 'escrow_deposit' THEN ABS(amount) ELSE 0 END), 0)::text AS escrow_deposits,
                COALESCE(SUM(CASE WHEN status = 'completed' AND type = 'cohost_payment' THEN ABS(amount) ELSE 0 END), 0)::text AS cohost_payments,
                COALESCE(SUM(CASE WHEN status = 'completed' AND type = 'cohost_refund' THEN amount ELSE 0 END), 0)::text AS wallet_refunds,
                COUNT(*)::int AS transaction_count
            FROM period
            GROUP BY 1
            ORDER BY 1
        `, [range.from, range.to, group]);

        const byTypeResult = await pool.query(`
            SELECT type, COUNT(*)::int AS count, COALESCE(SUM(amount), 0)::text AS total
            FROM transactions
            WHERE created_at >= $1::date AND created_at < ($2::date + INTERVAL '1 day')
            GROUP BY type
            ORDER BY type
        `, [range.from, range.to]);

        res.json({
            meta: {
                currency: FINANCE_CURRENCY,
                timezone: FINANCE_TIMEZONE_NOTE,
                from: range.from,
                to: range.to,
                days: range.days,
                group,
                generatedAt: new Date().toISOString(),
                provisional: true,
                reconciled: false,
                definitions: FINANCE_DEFINITIONS,
                limitations: FINANCE_KNOWN_LIMITATIONS
            },
            totals,
            buckets: bucketsResult.rows,
            byType: byTypeResult.rows.map((row) => {
                const meta = financeTypeMeta(row.type);
                return { ...row, typeLabel: meta.label, category: meta.category };
            }),
            currentPositions: {
                escrow: await queryFinanceEscrowPosition(),
                credits: await queryFinanceCredits()
            }
        });
    } catch (error) {
        console.error("Admin finance reports error:", error);
        res.status(500).json({ error: "Failed to load finance reports" });
    }
});

app.get("/api/admin/finance/transactions", authenticateToken, requirePermission("finance.read"), async (req, res) => {
    const filters = buildFinanceTransactionFilters(req.query);
    if (filters.error) {
        return res.status(400).json({ error: filters.error });
    }

    try {
        const rows = await queryFinanceTransactions(filters);
        const first = rows[0] || {};
        res.json({
            items: rows.map(mapFinanceTransaction),
            pagination: financePagination(first.total_count, filters.limit, filters.offset),
            totals: {
                signed: first.total_signed_amount || "0",
                credit: first.total_credit || "0",
                debit: first.total_debit || "0"
            },
            filters: {
                from: filters.range.from,
                to: filters.range.to,
                q: filters.q,
                flow: filters.flow,
                type: filters.type,
                status: filters.status,
                direction: filters.direction,
                issue: filters.issue,
                issueLabel: filters.issue === "all" ? null : FINANCE_TRANSACTION_ISSUES[filters.issue],
                userId: filters.userId,
                minAmount: filters.minAmount,
                maxAmount: filters.maxAmount
            },
            meta: {
                currency: FINANCE_CURRENCY,
                timezone: FINANCE_TIMEZONE_NOTE,
                provisional: true,
                reconciled: false
            }
        });
    } catch (error) {
        console.error("Admin finance transactions error:", error);
        res.status(500).json({ error: "Failed to load finance transactions" });
    }
});

app.get("/api/admin/finance/transactions/:id", authenticateToken, requirePermission("finance.read"), async (req, res) => {
    const id = parseFinanceId(req.params.id);
    if (!id) {
        return res.status(400).json({ error: "Invalid transaction ID" });
    }

    try {
        const detail = await loadFinanceTransactionDetail(id);
        if (!detail) {
            return res.status(404).json({ error: "Transaction not found" });
        }
        res.json({
            ...detail,
            meta: {
                currency: FINANCE_CURRENCY,
                timezone: FINANCE_TIMEZONE_NOTE,
                provisional: true,
                reconciled: false
            }
        });
    } catch (error) {
        console.error("Admin finance transaction detail error:", error);
        res.status(500).json({ error: "Failed to load transaction detail" });
    }
});

app.get("/api/admin/finance/payouts", authenticateToken, requirePermission("finance.read"), async (req, res) => {
    const filters = buildFinancePayoutFilters(req.query);
    if (filters.error) {
        return res.status(400).json({ error: filters.error });
    }

    try {
        const [rows, totals] = await Promise.all([
            queryFinancePayouts(filters),
            queryFinancePeriodTotals(filters.range.from, filters.range.to)
        ]);
        const first = rows[0] || {};
        res.json({
            items: rows.map(mapFinancePayout),
            pagination: financePagination(first.total_count, filters.limit, filters.offset),
            totals: {
                settled: totals.payouts_settled,
                pending: totals.payouts_pending,
                failed: totals.payouts_failed,
                completedCount: totals.completed_payout_count,
                pendingCount: totals.pending_payout_count,
                failedCount: totals.failed_payout_count,
                staleValue: totals.stale_pending_payout_value,
                staleCount: totals.stale_pending_payout_count
            },
            filters: {
                from: filters.range.from,
                to: filters.range.to,
                q: filters.q,
                status: filters.status,
                issue: filters.issue,
                issueLabel: filters.issue === "all" ? null : FINANCE_TRANSACTION_ISSUES[filters.issue]
            },
            meta: {
                currency: FINANCE_CURRENCY,
                timezone: FINANCE_TIMEZONE_NOTE,
                provisional: true,
                reconciled: false,
                historicalMethodAvailable: false,
                methodNote: "Current payout settings are shown because historical payout methods are not stored on transaction rows."
            }
        });
    } catch (error) {
        console.error("Admin finance payouts error:", error);
        res.status(500).json({ error: "Failed to load payouts" });
    }
});

app.get("/api/admin/finance/payouts/:id", authenticateToken, requirePermission("finance.read"), async (req, res) => {
    const id = parseFinanceId(req.params.id);
    if (!id) {
        return res.status(400).json({ error: "Invalid payout ID" });
    }

    try {
        const detail = await loadFinanceTransactionDetail(id);
        if (!detail || detail.transaction.type !== "payout") {
            return res.status(404).json({ error: "Payout not found" });
        }
        res.json({
            ...detail,
            meta: {
                currency: FINANCE_CURRENCY,
                timezone: FINANCE_TIMEZONE_NOTE,
                provisional: true,
                reconciled: false,
                historicalMethodAvailable: false
            }
        });
    } catch (error) {
        console.error("Admin finance payout detail error:", error);
        res.status(500).json({ error: "Failed to load payout detail" });
    }
});

app.get("/api/admin/finance/escrows", authenticateToken, requirePermission("finance.read"), async (req, res) => {
    const filters = buildFinanceEscrowFilters(req.query);
    if (filters.error) {
        return res.status(400).json({ error: filters.error });
    }

    try {
        const [rows, position] = await Promise.all([
            queryFinanceEscrows(filters),
            queryFinanceEscrowPosition()
        ]);
        const first = rows[0] || {};
        res.json({
            items: rows.map(mapFinanceEscrow),
            pagination: financePagination(first.total_count, filters.limit, filters.offset),
            position,
            filters: {
                from: filters.range.from,
                to: filters.range.to,
                q: filters.q,
                escrowStatus: filters.escrowStatus,
                campaignStatus: filters.campaignStatus,
                issue: filters.issue,
                issueLabel: filters.issue === "all" ? null : FINANCE_ESCROW_ISSUES[filters.issue]
            },
            meta: {
                currency: FINANCE_CURRENCY,
                timezone: FINANCE_TIMEZONE_NOTE,
                provisional: true,
                reconciled: false,
                depositLinkMethod: "Escrow transactions are linked by the campaign ID embedded in their legacy description.",
                limitations: FINANCE_KNOWN_LIMITATIONS
            }
        });
    } catch (error) {
        console.error("Admin finance escrows error:", error);
        res.status(500).json({ error: "Failed to load escrows" });
    }
});

app.get("/api/admin/finance/escrows/:id", authenticateToken, requirePermission("finance.read"), async (req, res) => {
    const id = parseFinanceId(req.params.id);
    if (!id) {
        return res.status(400).json({ error: "Invalid escrow ID" });
    }

    try {
        const rows = await queryFinanceEscrows({
            whereSql: "WHERE c.id = $1",
            params: [id],
            orderSql: "ORDER BY c.id DESC",
            limit: 1,
            offset: 0
        });
        if (rows.length === 0) {
            return res.status(404).json({ error: "Escrow campaign not found" });
        }
        const related = await pool.query(`
            SELECT t.id, t.creator_id, t.type, t.amount::text AS amount, t.status, t.transaction_id,
                   t.description, to_char(t.created_at, 'YYYY-MM-DD"T"HH24:MI:SS') AS created_at,
                   u.name AS user_name
            FROM transactions t
            LEFT JOIN users u ON u.id = t.creator_id
            WHERE (t.type = 'escrow_deposit' AND t.description LIKE 'Escrow deposit for campaign #' || $1 || ':%')
               OR (t.type = 'escrow_release' AND t.description LIKE 'Campaign sponsorship payout for #' || $1 || '%')
            ORDER BY t.created_at DESC, t.id DESC
        `, [id]);
        res.json({
            escrow: mapFinanceEscrow(rows[0]),
            relatedTransactions: related.rows.map(mapFinanceTransaction),
            meta: {
                currency: FINANCE_CURRENCY,
                timezone: FINANCE_TIMEZONE_NOTE,
                provisional: true,
                reconciled: false,
                limitations: FINANCE_KNOWN_LIMITATIONS
            }
        });
    } catch (error) {
        console.error("Admin finance escrow detail error:", error);
        res.status(500).json({ error: "Failed to load escrow detail" });
    }
});

app.get("/api/admin/finance/reconciliation", authenticateToken, requirePermission("finance.read"), async (req, res) => {
    try {
        const summary = await queryFinanceExceptionSummary();
        res.json({
            ...summary,
            meta: {
                currency: FINANCE_CURRENCY,
                timezone: FINANCE_TIMEZONE_NOTE,
                provisional: true,
                reconciled: false,
                scope: "All-time internal exceptions. Provider settlement import and matching are not available in Stage 1.",
                knownCodeIssue: "Deployed campaign constraints reject pending_deposit and deposit_failed, while current campaign code writes those values."
            }
        });
    } catch (error) {
        console.error("Admin finance reconciliation error:", error);
        res.status(500).json({ error: "Failed to load reconciliation exceptions" });
    }
});

app.get("/api/admin/finance/audit", authenticateToken, requirePermission("finance.read"), async (req, res) => {
    const limit = parseBoundedInt(req.query.limit, 20, 1, 100);
    const offset = parseBoundedInt(req.query.offset, 0, 0, 1000000);
    if (limit === null) return res.status(400).json({ error: "Limit must be between 1 and 100" });
    if (offset === null) return res.status(400).json({ error: "Offset is invalid" });

    try {
        const rows = await queryFinanceAudit(limit, offset);
        res.json({
            items: rows.map(mapFinanceAuditRow),
            pagination: financePagination(rows[0]?.total_count, limit, offset)
        });
    } catch (error) {
        console.error("Admin finance audit error:", error);
        res.status(500).json({ error: "Failed to load finance audit events" });
    }
});

app.get("/api/admin/finance/exports", authenticateToken, requirePermission("finance.export"), async (req, res) => {
    if (!req.staff.permissions.includes("finance.read")) {
        return res.status(403).json({
            error: "Finance read access is required to export finance data",
            code: "PERMISSION_DENIED",
            permission: "finance.read"
        });
    }
    const dataset = typeof req.query.dataset === "string" ? req.query.dataset : "";
    if (!["transactions", "payouts", "escrows", "summary"].includes(dataset)) {
        return res.status(400).json({ error: "Invalid export dataset" });
    }

    try {
        let rows = [];
        let headers = [];
        let numericColumns = [];
        let filename = `finance-${dataset}-${financeToday()}.csv`;
        let auditState = { dataset };

        if (dataset === "transactions") {
            const filters = buildFinanceTransactionFilters({ ...req.query, limit: "100", offset: "0" });
            if (filters.error) return res.status(400).json({ error: filters.error });
            filters.limit = 10001;
            const data = await queryFinanceTransactions(filters);
            if (data.length > 10000) {
                return res.status(400).json({ error: "Export is too large. Narrow the filters or date range." });
            }
            rows = data.map((row) => {
                const transaction = mapFinanceTransaction(row);
                return [
                    transaction.createdAt,
                    transaction.id,
                    transaction.typeLabel,
                    transaction.direction,
                    transaction.amount,
                    transaction.status,
                    transaction.reference || "",
                    transaction.userId || "",
                    transaction.userName || "",
                    transaction.description || "",
                    transaction.related.kind || "",
                    transaction.related.id || ""
                ];
            });
            headers = ["Created", "Transaction ID", "Type", "Direction", "Amount (KES)", "Status", "Reference", "Account ID", "Account", "Description", "Related type", "Related ID"];
            numericColumns = [4];
            filename = `finance-transactions-${filters.range.from}-to-${filters.range.to}.csv`;
            auditState = { dataset, from: filters.range.from, to: filters.range.to, flow: filters.flow, type: filters.type, status: filters.status, issue: filters.issue, q: filters.q, rowCount: rows.length };
        } else if (dataset === "payouts") {
            const filters = buildFinancePayoutFilters({ ...req.query, limit: "100", offset: "0" });
            if (filters.error) return res.status(400).json({ error: filters.error });
            filters.limit = 10001;
            const data = await queryFinancePayouts(filters);
            if (data.length > 10000) {
                return res.status(400).json({ error: "Export is too large. Narrow the filters or date range." });
            }
            rows = data.map((row) => {
                const payout = mapFinancePayout(row);
                return [
                    payout.createdAt,
                    payout.id,
                    payout.creator.id,
                    payout.creator.name || "",
                    payout.amount,
                    payout.status,
                    payout.reference || "",
                    payout.currentMethod || "",
                    payout.maskedDestination || "",
                    payout.ageHours === null ? "" : payout.ageHours.toFixed(2),
                    payout.description || ""
                ];
            });
            headers = ["Created", "Payout ID", "Creator ID", "Creator", "Amount (KES)", "Status", "Reference", "Current method", "Destination", "Age hours", "Description"];
            numericColumns = [4, 9];
            filename = `finance-payouts-${filters.range.from}-to-${filters.range.to}.csv`;
            auditState = { dataset, from: filters.range.from, to: filters.range.to, status: filters.status, issue: filters.issue, q: filters.q, rowCount: rows.length };
        } else if (dataset === "escrows") {
            const filters = buildFinanceEscrowFilters({ ...req.query, limit: "100", offset: "0" });
            if (filters.error) return res.status(400).json({ error: filters.error });
            filters.limit = 10001;
            const data = await queryFinanceEscrows(filters);
            if (data.length > 10000) {
                return res.status(400).json({ error: "Export is too large. Narrow the filters or date range." });
            }
            rows = data.map((row) => {
                const escrow = mapFinanceEscrow(row);
                return [
                    escrow.createdAt,
                    escrow.id,
                    escrow.title,
                    escrow.businessName || "",
                    escrow.budget || "0",
                    escrow.escrowAmount,
                    escrow.escrowStatus,
                    escrow.campaignStatus,
                    escrow.paymentMethod || "",
                    escrow.reference || "",
                    escrow.creatorName || "",
                    escrow.depositCount,
                    escrow.depositAmount,
                    escrow.releaseCount,
                    escrow.releaseAmount,
                    escrow.flags.map((flag) => flag.code).join("|")
                ];
            });
            headers = ["Created", "Campaign ID", "Title", "Business", "Budget", "Escrow amount", "Escrow status", "Campaign status", "Payment method", "Reference", "Selected creator", "Deposit count", "Deposit total", "Release count", "Release total", "Flags"];
            numericColumns = [4, 5, 12, 14];
            filename = `finance-escrows-${filters.range.from}-to-${filters.range.to}.csv`;
            auditState = { dataset, from: filters.range.from, to: filters.range.to, escrowStatus: filters.escrowStatus, campaignStatus: filters.campaignStatus, issue: filters.issue, q: filters.q, rowCount: rows.length };
        } else {
            const filters = buildFinanceTransactionFilters({ ...req.query, limit: "100", offset: "0" });
            if (filters.error) return res.status(400).json({ error: filters.error });
            const totals = await queryFinancePeriodTotals(filters.range.from, filters.range.to);
            rows = [
                ["External receipts", totals.external_receipts],
                ["Platform fees recorded", totals.platform_fees],
                ["Creator earnings", totals.creator_earnings],
                ["Fee deductions", totals.fee_deductions],
                ["Creator payable estimate", totals.creator_payable],
                ["Creator payable after pending payouts", totals.creator_payable_after_pending],
                ["Payouts settled", totals.payouts_settled],
                ["Payouts pending", totals.payouts_pending],
                ["Payouts failed", totals.payouts_failed],
                ["Escrow deposits (funding source unverified)", totals.escrow_deposits],
                ["Co-host payments (funding source unverified)", totals.cohost_payments],
                ["Wallet refunds", totals.wallet_refunds],
                ["Stale pending value", totals.stale_pending_value],
                ["Transactions", totals.transaction_count]
            ];
            headers = ["Metric", "Value"];
            numericColumns = [1];
            filename = `finance-summary-${filters.range.from}-to-${filters.range.to}.csv`;
            auditState = { dataset, from: filters.range.from, to: filters.range.to, rowCount: rows.length };
        }

        await writeFinanceAudit(
            req,
            "finance.export",
            "finance_export",
            null,
            `Exported ${dataset} finance data for ${auditState.from || "current"} to ${auditState.to || "current"}`,
            auditState
        );
        sendFinanceCsv(res, filename, headers, rows, numericColumns);
    } catch (error) {
        console.error("Admin finance export error:", error);
        res.status(500).json({ error: "Failed to export finance data" });
    }
});

// ========== CRON JOBS (REQ-09, REQ-14, REQ-15) ==========

// Daily at midnight EAT (UTC+3 = 21:00 UTC): recalculate active/dormant status
cron.schedule('0 21 * * *', async () => {
    console.log('⏰ Running daily active/dormant status recalculation...');
    try {
        // Reset daily free credit usage
        await pool.query(`UPDATE users SET free_credits_used_today = 0, free_credits_last_reset = CURRENT_DATE WHERE free_credits_last_reset < CURRENT_DATE OR free_credits_last_reset IS NULL`);
        
        // Recalculate active status
        const creators = await pool.query(`SELECT id FROM users WHERE is_creator = TRUE`);
        for (const creator of creators.rows) {
            const active = await isCreatorActive(creator.id);
            await pool.query(
                `UPDATE users SET is_active_creator = $1 WHERE id = $2`,
                [active, creator.id]
            );
        }
        
        // Update badge levels
        const allCreators = await pool.query(`SELECT id, badge_level, badge_downgrade_start FROM users WHERE is_creator = TRUE`);
        for (const creator of allCreators.rows) {
            const subCount = await pool.query(
                `SELECT COUNT(*) as count FROM subscriptions WHERE creator_id = $1 AND end_date > CURRENT_DATE AND payment_status = 'completed'`,
                [creator.id]
            );
            const newLevel = calculateBadgeLevel(parseInt(subCount.rows[0].count));
            
            if (newLevel < creator.badge_level) {
                // Start or continue downgrade grace period
                if (!creator.badge_downgrade_start) {
                    await pool.query(`UPDATE users SET badge_downgrade_start = CURRENT_DATE WHERE id = $1`, [creator.id]);
                } else {
                    const daysBelow = Math.floor((Date.now() - new Date(creator.badge_downgrade_start).getTime()) / (1000 * 60 * 60 * 24));
                    if (daysBelow >= 90) {
                        await pool.query(`UPDATE users SET badge_level = $1, badge_downgrade_start = NULL WHERE id = $2`, [newLevel, creator.id]);
                    }
                    // Day 60 warning would be handled by the dormancy email system
                }
            } else {
                // At or above level — reset grace period and update level
                await pool.query(`UPDATE users SET badge_level = $1, badge_downgrade_start = NULL WHERE id = $2`, [newLevel, creator.id]);
            }
        }
        
        // Expire free credits
        await pool.query(`UPDATE users SET free_credits_remaining = 0 WHERE free_credits_expiry < NOW() AND free_credits_remaining > 0`);
        
        // Expire boosts
        await pool.query(`UPDATE posts SET boost_package = NULL, boost_multiplier = 1 WHERE boost_expires_at < NOW() AND boost_package IS NOT NULL`);
        
        console.log('✅ Daily status recalculation complete');
    } catch (error) {
        console.error('❌ Daily cron error:', error);
    }
});

// Daily at 10:00 EAT (07:00 UTC): Send dormancy warning emails (REQ-15)
cron.schedule('0 7 * * *', async () => {
    console.log('📧 Running dormancy email check...');
    try {
        // Find users at day 25 of inactivity
        const day25Users = await pool.query(`
            SELECT u.id, u.name, u.email, u.last_sale_at
            FROM users u
            WHERE u.is_creator = TRUE 
            AND u.last_sale_at IS NOT NULL
            AND u.last_sale_at < NOW() - INTERVAL '25 days'
            AND u.last_sale_at >= NOW() - INTERVAL '26 days'
            AND u.is_active_creator = TRUE
            AND NOT EXISTS (SELECT 1 FROM dormancy_emails de WHERE de.user_id = u.id AND de.email_type = 'day25' AND de.sent_at > NOW() - INTERVAL '7 days')
        `);
        
        for (const user of day25Users.rows) {
            console.log(`📧 Would send day-25 dormancy email to ${user.email}`);
            // TODO: Integrate with email service (SendGrid, Resend, etc.)
            // For now, just log it
            await pool.query(
                `INSERT INTO dormancy_emails (user_id, email_type) VALUES ($1, 'day25')`,
                [user.id]
            );
        }
        
        // Find users at day 27 of inactivity
        const day27Users = await pool.query(`
            SELECT u.id, u.name, u.email, u.last_sale_at
            FROM users u
            WHERE u.is_creator = TRUE 
            AND u.last_sale_at IS NOT NULL
            AND u.last_sale_at < NOW() - INTERVAL '27 days'
            AND u.last_sale_at >= NOW() - INTERVAL '28 days'
            AND u.is_active_creator = TRUE
            AND NOT EXISTS (SELECT 1 FROM dormancy_emails de WHERE de.user_id = u.id AND de.email_type = 'day27' AND de.sent_at > NOW() - INTERVAL '7 days')
        `);
        
        for (const user of day27Users.rows) {
            console.log(`📧 Would send day-27 dormancy email to ${user.email}`);
            await pool.query(
                `INSERT INTO dormancy_emails (user_id, email_type) VALUES ($1, 'day27')`,
                [user.id]
            );
        }
        
        console.log(`✅ Dormancy emails: ${day25Users.rowCount} day-25, ${day27Users.rowCount} day-27`);
    } catch (error) {
        console.error('❌ Dormancy email cron error:', error);
    }
});

// Monthly on the 1st at midnight EAT: Disburse badge rewards (REQ-14)
cron.schedule('0 21 1 * *', async () => {
    console.log('🏅 Running monthly badge credit disbursement...');
    try {
        const creators = await pool.query(
            `SELECT id, badge_level FROM users WHERE is_creator = TRUE AND badge_level > 0`
        );
        
        for (const creator of creators.rows) {
            const badge = BADGE_INFO[creator.badge_level];
            if (badge && badge.credits > 0) {
                await pool.query(
                    `UPDATE users SET credits = credits + $1 WHERE id = $2`,
                    [badge.credits, creator.id]
                );
                await pool.query(
                    `INSERT INTO credit_transactions (user_id, amount, type, description, expires_at)
                     VALUES ($1, $2, 'badge_reward', $3, NOW() + INTERVAL '90 days')`,
                    [creator.id, badge.credits, `Monthly ${badge.name} badge reward`]
                );
                console.log(`🏅 Disbursed ${badge.credits} credits to creator #${creator.id} (${badge.name} badge)`);
            }
        }
        
        console.log(`✅ Monthly badge disbursement complete: ${creators.rowCount} creators processed`);
    } catch (error) {
        console.error('❌ Monthly badge cron error:', error);
    }
});

// ==========================================
// LIVE SESSIONS API
// ==========================================

// In-memory chat mock
const activeLiveChats = new Map(); // sessionId -> array of chat messages

app.post('/api/live/start', authenticateToken, async (req, res) => {
    const { title, description } = req.body;
    const sessionId = 'live_' + Date.now() + '_' + Math.floor(Math.random() * 1000);
    
    try {
        await pool.query(`
            INSERT INTO live_sessions (id, creator_id, title, description)
            VALUES ($1, $2, $3, $4)
        `, [sessionId, req.user.id, title, description]);
        
        activeLiveChats.set(sessionId, []);
        
        res.json({ sessionId, status: 'active' });
    } catch (error) {
        console.error('Start live session error:', error);
        res.status(500).json({ error: 'Failed to start live session' });
    }
});

app.post('/api/live/deduct-credits', authenticateToken, async (req, res) => {
    const { sessionId, amount, minute } = req.body;
    try {
        // Deduct credits from user
        const updateRes = await pool.query(`
            UPDATE users 
            SET credits = GREATEST(0, credits - $1)
            WHERE id = $2 AND credits >= $1
            RETURNING credits
        `, [amount, req.user.id]);
        
        if (updateRes.rowCount === 0) {
            return res.status(400).json({ error: 'Insufficient credits' });
        }
        
        // Log in credit_transactions
        await pool.query(`
            INSERT INTO credit_transactions (user_id, amount, type, description)
            VALUES ($1, $2, 'live_session', $3)
        `, [req.user.id, -amount, `Live session billing for minute ${minute}`]);
        
        // Update session credits_used
        await pool.query(`
            UPDATE live_sessions 
            SET credits_used = credits_used + $1 
            WHERE id = $2
        `, [amount, sessionId]);
        
        res.json({ success: true, remaining: updateRes.rows[0].credits });
    } catch (error) {
        console.error('Live deduct error:', error);
        res.status(500).json({ error: 'Failed to deduct credits' });
    }
});

app.post('/api/live/end', authenticateToken, async (req, res) => {
    const { sessionId, durationSeconds, creditsUsed } = req.body;
    try {
        await pool.query(`
            UPDATE live_sessions 
            SET status = 'ended', ended_at = NOW() 
            WHERE id = $1 AND creator_id = $2
        `, [sessionId, req.user.id]);
        
        // Cleanup chat memory
        activeLiveChats.delete(sessionId);
        
        // Notify viewers
        if (global.io) {
            global.io.to(`live:${sessionId}`).emit('live:ended', { sessionId });
        }
        
        res.json({ success: true });
    } catch (error) {
        console.error('Live end error:', error);
        res.status(500).json({ error: 'Failed to end live session' });
    }
});

app.post('/api/live/chat', authenticateToken, async (req, res) => {
    const { sessionId, message } = req.body;
    if (!activeLiveChats.has(sessionId)) {
        activeLiveChats.set(sessionId, []);
    }
    const chat = activeLiveChats.get(sessionId);
    chat.push(message);
    // limit to last 200 messages
    if (chat.length > 200) chat.shift();
    
    // Broadcast to live room
    if (global.io) {
        global.io.to(`live:${sessionId}`).emit('live:chat', message);
    }
    
    res.json({ success: true });
});

app.post('/api/live/donate', authenticateToken, async (req, res) => {
    const { sessionId, donation } = req.body;
    try {
        await pool.query(`
            INSERT INTO live_donations (session_id, donor_id, amount, message)
            VALUES ($1, $2, $3, $4)
        `, [sessionId, req.user.id, donation.amount, donation.message]);
        
        await pool.query(`
            UPDATE live_sessions 
            SET total_donations = total_donations + $1 
            WHERE id = $2
        `, [donation.amount, sessionId]);
        
        // Broadcast to live room
        if (global.io) {
            global.io.to(`live:${sessionId}`).emit('live:donation', donation);
        }
        
        res.json({ success: true });
    } catch (error) {
        console.error('Live donate error:', error);
        res.status(500).json({ error: 'Failed to process donation' });
    }
});

app.post('/api/live/report', authenticateToken, async (req, res) => {
    const { sessionId, reason } = req.body;
    try {
        console.log(`Report received for session ${sessionId}: ${reason} by user ${req.user.id}`);
        res.json({ success: true });
    } catch (error) {
        console.error('Live report error:', error);
        res.status(500).json({ error: 'Failed to submit report' });
    }
});

app.get(['/api/live/active', '/live/active'], async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT ls.id AS "sessionId", ls.title, ls.started_at AS "startedAt", ls.viewers,
                   u.name AS "hostName", cp.profile_image AS "hostAvatar"
            FROM live_sessions ls
            JOIN users u ON ls.creator_id = u.id
            LEFT JOIN creators_page cp ON ls.creator_id = cp.user_id
            WHERE ls.status = 'active'
            ORDER BY ls.viewers DESC
        `);
        res.json(result.rows);
    } catch (error) {
        console.error('Live active streams fetch error:', error);
        res.status(500).json({ error: 'Failed to fetch active streams' });
    }
});

app.get('/api/live/session/:id', async (req, res) => {
    const { id } = req.params;
    try {
        const result = await pool.query(`
            SELECT ls.id AS "sessionId", ls.title, ls.started_at AS "startedAt", ls.viewers,
                   ls.status,
                   u.name AS "hostName", cp.profile_image AS "hostAvatar"
            FROM live_sessions ls
            JOIN users u ON ls.creator_id = u.id
            LEFT JOIN creators_page cp ON ls.creator_id = cp.user_id
            WHERE ls.id = $1
        `, [id]);
        
        if (result.rowCount === 0) {
            return res.status(404).json({ error: 'Session not found' });
        }
        
        const session = result.rows[0];
        session.isLive = session.status === 'active';
        
        // Attach chat and donations
        session.chat = activeLiveChats.get(id) || [];
        
        const donResult = await pool.query(`
            SELECT ld.amount, ld.message, u.name AS "donorName", cp.profile_image AS avatar
            FROM live_donations ld
            JOIN users u ON ld.donor_id = u.id
            LEFT JOIN creators_page cp ON ld.donor_id = cp.user_id
            WHERE ld.session_id = $1
            ORDER BY ld.created_at ASC
        `, [id]);
        
        session.donations = donResult.rows;
        
        res.json(session);
    } catch (error) {
        console.error('Live session fetch error:', error);
        res.status(500).json({ error: 'Failed to fetch session' });
    }
});

// ==========================================
// CO-HOSTING API
// ==========================================

// ---- Helper: Create a persistent notification and emit via Socket.io ----
async function createNotification(userId, type, title, message, data = {}) {
    try {
        const result = await pool.query(
            `INSERT INTO notifications (user_id, type, title, message, data)
             VALUES ($1, $2, $3, $4, $5) RETURNING *`,
            [userId, type, title, message, JSON.stringify(data)]
        );
        // Emit real-time notification via Socket.io
        if (global.io) {
            global.io.to(`user:${userId}`).emit('notification', result.rows[0]);
        }
        return result.rows[0];
    } catch (error) {
        console.error('Error creating notification:', error);
    }
}

// ---- Helper: Check co-hosting eligibility ----
async function checkCohostEligibility(creatorId) {
    const [referrals, subscribers, followers] = await Promise.all([
        pool.query(
            `SELECT COUNT(*) as count FROM users WHERE referred_by = $1 AND is_active_creator = TRUE`,
            [creatorId]
        ),
        pool.query(
            `SELECT COUNT(*) as count FROM subscriptions WHERE creator_id = $1 AND end_date > CURRENT_DATE AND payment_status = 'completed'`,
            [creatorId]
        ),
        pool.query(
            `SELECT COUNT(*) as count FROM followers WHERE following_id = $1`,
            [creatorId]
        )
    ]);

    const activeReferrals = parseInt(referrals.rows[0].count, 10);
    const activeSubscribers = parseInt(subscribers.rows[0].count, 10);
    const followerCount = parseInt(followers.rows[0].count, 10);

    return {
        eligible: activeReferrals >= 10 && activeSubscribers >= 10 && followerCount >= 10,
        activeReferrals,
        activeSubscribers,
        followerCount,
        requirements: {
            referrals: { required: 10, current: activeReferrals, met: activeReferrals >= 10 },
            subscribers: { required: 10, current: activeSubscribers, met: activeSubscribers >= 10 },
            followers: { required: 10, current: followerCount, met: followerCount >= 10 }
        }
    };
}

// ---- Helper: Process co-hosting revenue split (65% Host / 15% Referrer / remainder Platform) ----
async function processCohostRevenueSplit(requestId, hostId, totalAmount, transactionId, db = pool) {
    const hostAmount = Math.floor(totalAmount * 0.65);
    let referrerAmount = 0;
    let platformAmount = 0;
    let referrerId = null;

    // Find if host was referred
    const hostResult = await db.query(
        `SELECT referred_by FROM users WHERE id = $1`, [hostId]
    );
    referrerId = hostResult.rows[0]?.referred_by || null;

    if (referrerId) {
        const referrerActive = await isCreatorActive(referrerId);
        if (referrerActive) {
            referrerAmount = Math.floor(totalAmount * 0.15);
        }
    }
    platformAmount = totalAmount - hostAmount - referrerAmount;

    // Record host earning
    await db.query(
        `INSERT INTO transactions (creator_id, type, amount, status, transaction_id, description)
         VALUES ($1, 'cohost_host_earning', $2, 'completed', $3, $4)`,
        [hostId, hostAmount, `CH-${transactionId}`, `Co-host earning from request #${requestId}`]
    );

    // Record referrer earning if applicable
    if (referrerId && referrerAmount > 0) {
        await db.query(
            `INSERT INTO transactions (creator_id, type, amount, status, transaction_id, description)
             VALUES ($1, 'cohost_referrer_earning', $2, 'completed', $3, $4)`,
            [referrerId, referrerAmount, `CHR-${transactionId}`, `Co-host referral earning from host #${hostId}`]
        );
    }

    // Record platform fee
    if (platformAmount > 0) {
        await db.query(
            `INSERT INTO transactions (creator_id, type, amount, status, transaction_id, description)
             VALUES ($1, 'cohost_platform_fee', $2, 'completed', $3, $4)`,
            [hostId, -platformAmount, `CHPF-${transactionId}`, `Platform fee for co-host request #${requestId}`]
        );
    }

    // Update host's last_sale_at
    await db.query(
        `UPDATE users SET last_sale_at = NOW(), is_active_creator = TRUE WHERE id = $1`,
        [hostId]
    );

    return { hostAmount, referrerAmount, platformAmount };
}

async function publishCohostRequest(request, db = pool) {
    const publication = await db.query(
        `UPDATE cohost_requests
         SET status = 'published', payment_status = 'completed', reviewed_at = NOW()
         WHERE id = $1 AND status = 'pending_approval' AND payment_status = 'held'
           AND expires_at > NOW()
         RETURNING *`,
        [request.id]
    );
    if (publication.rowCount === 0) {
        throw new Error("Co-post request is no longer eligible for approval");
    }

    const postResult = await db.query(
        `INSERT INTO posts (user_id, type, title, caption, tags, images, video_url, audio_url,
                            is_copost, cohost_request_id, cohost_host_id, status, is_draft, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, TRUE, $9, $10, 'approved', FALSE, NOW() + INTERVAL '30 days')
         RETURNING id`,
        [request.guest_id, request.post_type || 'text', request.post_title, request.post_caption,
            request.post_tags || '{}', JSON.stringify(request.post_images || []),
            request.post_video_url, request.post_audio_url, request.id, request.host_id]
    );

    const paymentReference = request.payment_reference || `CH-${request.id}`;
    await processCohostRevenueSplit(request.id, request.host_id, request.price, paymentReference, db);
    return postResult.rows[0].id;
}

async function refundCohostRequest(requestId) {
    const client = await pool.connect();
    let transactionStarted = false;
    try {
        await client.query("BEGIN");
        transactionStarted = true;
        const locked = await client.query(
            `SELECT * FROM cohost_requests
             WHERE id = $1 AND status IN ('rejected', 'expired') AND payment_status = 'held'
             FOR UPDATE`,
            [requestId]
        );
        if (locked.rowCount === 0) {
            await client.query("COMMIT");
            transactionStarted = false;
            return { status: "not_required" };
        }

        const request = locked.rows[0];
        if (request.payment_method === "wallet") {
            await client.query(
                "UPDATE users SET credits = credits + $1 WHERE id = $2",
                [request.price, request.guest_id]
            );
            await client.query(
                `INSERT INTO transactions (creator_id, type, amount, status, transaction_id, description)
                 VALUES ($1, 'cohost_refund', $2, 'completed', $3, $4)`,
                [request.guest_id, request.price, `CHREF-${request.id}`, `Refund for co-post request #${request.id}`]
            );
            await client.query(
                "UPDATE cohost_requests SET payment_status = 'refunded' WHERE id = $1",
                [request.id]
            );
            await client.query("COMMIT");
            transactionStarted = false;
            return { status: "refunded" };
        }

        if (request.payment_method !== "mpesa" || !/^254[71]\d{8}$/.test(request.mpesa_phone || "")) {
            await client.query("ROLLBACK");
            transactionStarted = false;
            throw new Error(`Cannot initiate M-Pesa refund for co-post request #${request.id}: payer phone is unavailable`);
        }

        const refundReference = `CHREF-${request.id}-${Date.now()}`;
        const refundResult = await client.query(
            `INSERT INTO transactions (creator_id, type, amount, status, transaction_id, description)
             VALUES ($1, 'cohost_refund', $2, 'pending', $3, $4)
             RETURNING id`,
            [request.guest_id, request.price, refundReference, `CoHost refund request #${request.id}`]
        );
        await client.query(
            "UPDATE cohost_requests SET payment_status = 'refunding' WHERE id = $1",
            [request.id]
        );
        await client.query("COMMIT");
        transactionStarted = false;

        try {
            const accessToken = await getAccessToken();
            const endpoint = process.env.MPESA_ENV === "sandbox"
                ? "https://sandbox.safaricom.co.ke/mpesa/b2c/v1/paymentrequest"
                : "https://api.safaricom.co.ke/mpesa/b2c/v1/paymentrequest";
            const response = await axios.post(endpoint, {
                InitiatorName: process.env.MPESA_INITIATOR_NAME,
                SecurityCredential: env.SECURITY_CREDENTIAL,
                CommandID: "BusinessPayment",
                Amount: request.price,
                PartyA: process.env.PAYBILL_NUMBER,
                PartyB: request.mpesa_phone,
                Remarks: `Co-host refund for request ${request.id}`,
                QueueTimeOutURL: process.env.MPESA_B2C_TIMEOUT_URL,
                ResultURL: process.env.MPESA_B2C_CALLBACK_URL,
                Occasion: `CH-${request.id}`
            }, {
                headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" }
            });
            if (response.data.ResponseCode !== "0" || !response.data.OriginatorConversationID) {
                throw new Error(response.data.ResponseDescription || "M-Pesa did not accept the refund request");
            }
            await pool.query(
                "UPDATE transactions SET transaction_id = $1 WHERE id = $2 AND status = 'pending'",
                [response.data.OriginatorConversationID, refundResult.rows[0].id]
            );
            return { status: "refunding" };
        } catch (error) {
            await pool.query(
                "UPDATE transactions SET status = 'failed', description = $1 WHERE id = $2 AND status = 'pending'",
                [`CoHost refund initiation failed: ${error.message}`, refundResult.rows[0].id]
            );
            await pool.query(
                "UPDATE cohost_requests SET payment_status = 'held' WHERE id = $1 AND payment_status = 'refunding'",
                [request.id]
            );
            throw error;
        }
    } catch (error) {
        if (transactionStarted) await client.query("ROLLBACK").catch(() => {});
        throw error;
    } finally {
        client.release();
    }
}

// GET /api/cohost/eligibility — Check if current user meets hosting requirements
app.get("/api/cohost/eligibility", authenticateToken, requireAccountType("creator"), async (req, res) => {
    try {
        const eligibility = await checkCohostEligibility(req.user.id);
        res.json(eligibility);
    } catch (error) {
        console.error("Cohost eligibility error:", error);
        res.status(500).json({ error: "Failed to check eligibility", details: error.message });
    }
});

// GET /api/cohost/settings/:creatorId — Get a creator's co-host settings
app.get("/api/cohost/settings/:creatorId", async (req, res) => {
    try {
        const { creatorId } = req.params;
        const result = await pool.query(
            `SELECT COALESCE(cs.enabled, TRUE) AS enabled,
                    COALESCE(cs.price, 100) AS price,
                    COALESCE(cs.max_daily_posts, 5) AS max_daily_posts,
                    cs.description, u.id AS creator_id, u.name AS creator_name,
                    cp.profile_image
             FROM users u
             JOIN creators_page cp ON cp.user_id = u.id
             LEFT JOIN cohost_settings cs ON cs.creator_id = u.id
             WHERE u.id = $1 AND COALESCE(u.account_type, 'creator') = 'creator'`,
            [creatorId]
        );

        if (result.rowCount === 0) {
            return res.status(404).json({ error: "Creator profile not found" });
        }

        res.json(result.rows[0]);
    } catch (error) {
        console.error("Get cohost settings error:", error);
        res.status(500).json({ error: "Failed to fetch co-host settings" });
    }
});

// PUT /api/cohost/settings — Enable/disable co-hosting, set price
app.put("/api/cohost/settings", authenticateToken, requireAccountType("creator"), async (req, res) => {
    try {
        const creatorId = req.user.id;
        const { enabled, price, max_daily_posts, description } = req.body;

        // Verify creator
        const creatorCheck = await pool.query(
            `SELECT 1 FROM creators_page WHERE user_id = $1`, [creatorId]
        );
        if (creatorCheck.rowCount === 0) {
            return res.status(403).json({ error: "You must be a creator to enable co-hosting" });
        }

        // Validate price
        const parsedPrice = Number.parseInt(price, 10);
        if (!Number.isInteger(parsedPrice) || parsedPrice < 100) {
            return res.status(400).json({ error: "Minimum co-hosting price is Kes. 100" });
        }

        const result = await pool.query(
            `INSERT INTO cohost_settings (creator_id, enabled, price, max_daily_posts, description, updated_at)
             VALUES ($1, $2, $3, 5, $4, NOW())
             ON CONFLICT (creator_id) DO UPDATE SET
                enabled = $2, price = $3, max_daily_posts = 5, description = $4, updated_at = NOW()
             RETURNING *`,
            [creatorId, !!enabled, parsedPrice, description || null]
        );

        res.json({ message: "Co-host settings updated", settings: result.rows[0] });
    } catch (error) {
        console.error("Update cohost settings error:", error);
        res.status(500).json({ error: "Failed to update co-host settings" });
    }
});

// POST /api/cohost/request — Guest submits a co-post request
app.post("/api/cohost/request", authenticateToken, requireAccountType("creator", "business"), uploadLimiter, upload.fields([
    { name: 'images', maxCount: 10 },
    { name: 'video', maxCount: 1 },
    { name: 'audio', maxCount: 1 }
]), requireAccountType("creator", "business"), async (req, res) => {
    try {
        const guestId = req.user.id;
        const { host_id, title, caption, type, tags } = req.body;

        if (!host_id || isNaN(host_id)) {
            return res.status(400).json({ error: "Invalid host ID" });
        }
        if (parseInt(host_id) === guestId) {
            return res.status(400).json({ error: "You cannot co-post on your own profile" });
        }

        // Check host has co-hosting enabled
        const hostSettings = await pool.query(
            `SELECT COALESCE(cs.price, 100) AS price,
                    COALESCE(cs.description, '') AS description
             FROM users u
             JOIN creators_page cp ON cp.user_id = u.id
             LEFT JOIN cohost_settings cs ON cs.creator_id = u.id
             WHERE u.id = $1 AND COALESCE(u.account_type, 'creator') = 'creator'
               AND COALESCE(cs.enabled, TRUE) = TRUE`,
            [host_id]
        );
        if (hostSettings.rowCount === 0) {
            return res.status(400).json({ error: "This creator does not have co-hosting enabled" });
        }

        const settings = hostSettings.rows[0];

        // Check for existing pending request from same guest to same host
        const existingRequest = await pool.query(
            `SELECT id FROM cohost_requests
             WHERE guest_id = $1 AND host_id = $2
               AND status IN ('pending', 'pending_approval')
               AND payment_status IN ('pending', 'held')`,
            [guestId, host_id]
        );
        if (existingRequest.rowCount > 0) {
            return res.status(400).json({ error: "You already have a pending co-post request with this creator" });
        }

        // Upload media files if provided
        let imageUrls = [];
        let videoUrl = null;
        let audioUrl = null;

        if (req.files?.images) {
            for (const file of req.files.images) {
                const fileName = `cohost/${Date.now()}_${Math.random().toString(36).substring(7)}_${file.originalname}`;
                const { error: uploadError } = await supabase.storage
                    .from('uploads')
                    .upload(fileName, file.buffer, { contentType: file.mimetype });
                if (uploadError) throw uploadError;
                const { data: urlData } = supabase.storage.from('uploads').getPublicUrl(fileName);
                imageUrls.push({ url: urlData.publicUrl, caption: '' });
            }
        }

        if (req.files?.video?.[0]) {
            const file = req.files.video[0];
            const fileName = `cohost/${Date.now()}_${file.originalname}`;
            const { error: uploadError } = await supabase.storage
                .from('uploads')
                .upload(fileName, file.buffer, { contentType: file.mimetype });
            if (uploadError) throw uploadError;
            const { data: urlData } = supabase.storage.from('uploads').getPublicUrl(fileName);
            videoUrl = urlData.publicUrl;
        }

        if (req.files?.audio?.[0]) {
            const file = req.files.audio[0];
            const fileName = `cohost/${Date.now()}_${file.originalname}`;
            const { error: uploadError } = await supabase.storage
                .from('uploads')
                .upload(fileName, file.buffer, { contentType: file.mimetype });
            if (uploadError) throw uploadError;
            const { data: urlData } = supabase.storage.from('uploads').getPublicUrl(fileName);
            audioUrl = urlData.publicUrl;
        }

        const parsedTags = tags ? (Array.isArray(tags) ? tags : JSON.parse(tags)) : [];

        // Create the co-host request
        const result = await pool.query(
            `INSERT INTO cohost_requests (guest_id, host_id, price, status, expires_at, post_title, post_caption, post_type, post_images, post_video_url, post_audio_url, post_tags)
             VALUES ($1, $2, $3, 'pending', NULL, $4, $5, $6, $7, $8, $9, $10)
             RETURNING *`,
            [guestId, host_id, settings.price, title || null, caption || null, type || 'text',
             JSON.stringify(imageUrls), videoUrl, audioUrl, parsedTags]
        );

        res.status(201).json({
            message: "Draft submitted. Complete payment to send it to the host for review.",
            request: result.rows[0]
        });
    } catch (error) {
        console.error("Create cohost request error:", error);
        res.status(500).json({ error: "Failed to submit co-post request", details: error.message });
    }
});

// GET /api/cohost/requests/incoming — Host views pending co-post requests
app.get("/api/cohost/requests/incoming", authenticateToken, requireAccountType("creator"), async (req, res) => {
    try {
        const hostId = req.user.id;
        const { status = 'pending_approval', limit = 20, offset = 0 } = req.query;

        let query = `
            SELECT cr.*, u.name as guest_name, cp.profile_image as guest_avatar, u.badge_level as guest_badge_level
            FROM cohost_requests cr
            JOIN users u ON cr.guest_id = u.id
            LEFT JOIN creators_page cp ON cr.guest_id = cp.user_id
            WHERE cr.host_id = $1
        `;
        const params = [hostId];

        if (status !== 'all') {
            query += ` AND cr.status = $${params.length + 1}`;
            params.push(status);
        }

        query += ` ORDER BY cr.submitted_at DESC LIMIT $${params.length + 1} OFFSET $${params.length + 2}`;
        params.push(parseInt(limit), parseInt(offset));

        const result = await pool.query(query, params);

        // Also get total count
        let countQuery = `SELECT COUNT(*) FROM cohost_requests WHERE host_id = $1`;
        const countParams = [hostId];
        if (status !== 'all') {
            countQuery += ` AND status = $2`;
            countParams.push(status);
        }
        const countResult = await pool.query(countQuery, countParams);

        res.json({
            requests: result.rows,
            total: parseInt(countResult.rows[0].count)
        });
    } catch (error) {
        console.error("Fetch incoming cohost requests error:", error);
        res.status(500).json({ error: "Failed to fetch co-post requests" });
    }
});

// GET /api/cohost/requests/outgoing — Guest views their sent requests
app.get("/api/cohost/requests/outgoing", authenticateToken, async (req, res) => {
    try {
        const guestId = req.user.id;
        const { status = 'all', limit = 20, offset = 0 } = req.query;

        let query = `
            SELECT cr.*, u.name as host_name, cp.profile_image as host_avatar, u.badge_level as host_badge_level
            FROM cohost_requests cr
            JOIN users u ON cr.host_id = u.id
            LEFT JOIN creators_page cp ON cr.host_id = cp.user_id
            WHERE cr.guest_id = $1
        `;
        const params = [guestId];

        if (status !== 'all') {
            query += ` AND cr.status = $${params.length + 1}`;
            params.push(status);
        }

        query += ` ORDER BY cr.submitted_at DESC LIMIT $${params.length + 1} OFFSET $${params.length + 2}`;
        params.push(parseInt(limit), parseInt(offset));

        const result = await pool.query(query, params);

        let countQuery = `SELECT COUNT(*) FROM cohost_requests WHERE guest_id = $1`;
        const countParams = [guestId];
        if (status !== 'all') {
            countQuery += ` AND status = $2`;
            countParams.push(status);
        }
        const countResult = await pool.query(countQuery, countParams);

        res.json({
            requests: result.rows,
            total: parseInt(countResult.rows[0].count)
        });
    } catch (error) {
        console.error("Fetch outgoing cohost requests error:", error);
        res.status(500).json({ error: "Failed to fetch co-post requests" });
    }
});

// GET /api/cohost/requests/:id — Get single request detail
app.get("/api/cohost/requests/:id", authenticateToken, async (req, res) => {
    try {
        const { id } = req.params;
        const userId = req.user.id;

        const result = await pool.query(
            `SELECT cr.*,
                    gu.name as guest_name, gcp.profile_image as guest_avatar, gu.badge_level as guest_badge_level,
                    hu.name as host_name, hcp.profile_image as host_avatar, hu.badge_level as host_badge_level
             FROM cohost_requests cr
             JOIN users gu ON cr.guest_id = gu.id
             LEFT JOIN creators_page gcp ON cr.guest_id = gcp.user_id
             JOIN users hu ON cr.host_id = hu.id
             LEFT JOIN creators_page hcp ON cr.host_id = hcp.user_id
             WHERE cr.id = $1 AND (cr.guest_id = $2 OR cr.host_id = $2)`,
            [id, userId]
        );

        if (result.rowCount === 0) {
            return res.status(404).json({ error: "Co-post request not found" });
        }

        res.json(result.rows[0]);
    } catch (error) {
        console.error("Fetch cohost request detail error:", error);
        res.status(500).json({ error: "Failed to fetch co-post request" });
    }
});

// PUT /api/cohost/requests/:id/approve — Host approves a request
app.put("/api/cohost/requests/:id/approve", authenticateToken, requireAccountType("creator"), async (req, res) => {
    let client;
    let transactionStarted = false;
    try {
        const { id } = req.params;
        const hostId = req.user.id;
        client = await pool.connect();
        await client.query("BEGIN");
        transactionStarted = true;

        await client.query("SELECT id FROM users WHERE id = $1 FOR UPDATE", [hostId]);
        const requestResult = await client.query(
            `SELECT * FROM cohost_requests
             WHERE id = $1 AND host_id = $2 AND status = 'pending_approval'
               AND payment_status = 'held' AND expires_at > NOW()
             FOR UPDATE`,
            [id, hostId]
        );
        if (requestResult.rowCount === 0) {
            await client.query("ROLLBACK");
            transactionStarted = false;
            return res.status(404).json({ error: "Paid co-post request is not pending approval" });
        }
        const request = requestResult.rows[0];
        const accepted = await client.query(
            `SELECT COUNT(*)::int AS count FROM cohost_requests
             WHERE host_id = $1 AND status = 'published'
               AND reviewed_at >= NOW() - INTERVAL '24 hours'`,
            [hostId]
        );
        if (accepted.rows[0].count >= 5) {
            await client.query("ROLLBACK");
            transactionStarted = false;
            return res.status(409).json({ error: "The host has reached the maximum of five accepted co-posts in a rolling 24-hour period" });
        }

        const postId = await publishCohostRequest(request, client);
        await client.query("COMMIT");
        transactionStarted = false;
        await createNotification(
            request.guest_id,
            "cohost_post_published",
            "Your Co-Post is Live!",
            "The host approved your paid co-post. It is now visible on both profiles and feeds.",
            { requestId: Number(id), hostId, postId }
        );
        await createNotification(
            hostId,
            "cohost_post_published",
            "Co-Post Published",
            "The paid co-post is now live on your profile.",
            { requestId: Number(id), guestId: request.guest_id, postId }
        );
        res.json({ message: "Co-post approved and published", postId });
    } catch (error) {
        if (transactionStarted && client) await client.query("ROLLBACK").catch(() => {});
        console.error("Approve cohost request error:", error);
        res.status(500).json({ error: "Failed to approve co-post request" });
    } finally {
        if (client) client.release();
    }
});

// PUT /api/cohost/requests/:id/reject — Host rejects a request
app.put("/api/cohost/requests/:id/reject", authenticateToken, requireAccountType("creator"), async (req, res) => {
    let client;
    let transactionStarted = false;
    try {
        const { id } = req.params;
        const hostId = req.user.id;
        client = await pool.connect();
        await client.query("BEGIN");
        transactionStarted = true;
        const requestResult = await client.query(
            `UPDATE cohost_requests
             SET status = 'rejected', reviewed_at = NOW()
             WHERE id = $1 AND host_id = $2 AND status = 'pending_approval'
               AND payment_status = 'held' AND expires_at > NOW()
             RETURNING *`,
            [id, hostId]
        );
        if (requestResult.rowCount === 0) {
            await client.query("ROLLBACK");
            transactionStarted = false;
            return res.status(404).json({ error: "Paid co-post request is not pending approval" });
        }
        const request = requestResult.rows[0];
        await client.query("COMMIT");
        transactionStarted = false;
        client.release();
        client = null;

        const refund = await refundCohostRequest(request.id);
        const isRefunded = refund.status === "refunded";
        await createNotification(
            request.guest_id,
            'cohost_request_rejected',
            'Co-Post Request Declined',
            isRefunded
                ? `The host declined your request. Your KES ${request.price} payment has been refunded.`
                : `The host declined your request. Your KES ${request.price} M-Pesa refund is being processed.`,
            { requestId: Number(id), hostId, refundStatus: refund.status }
        );

        res.json({ message: "Co-post request rejected", refundStatus: refund.status });
    } catch (error) {
        if (transactionStarted && client) await client.query("ROLLBACK").catch(() => {});
        console.error("Reject cohost request error:", error);
        res.status(500).json({ error: "The request was rejected, but refund processing could not be completed or initiated. Please contact support.", details: error.message });
    } finally {
        if (client) client.release();
    }
});

// POST /api/cohost/pay — Guest pays for an approved co-post request
app.post("/api/cohost/pay", authenticateToken, requireAccountType("creator", "business"), async (req, res) => {
    let client;
    let transactionStarted = false;
    try {
        const guestId = req.user.id;
        const { requestId, payment_method, phoneNumber } = req.body;

        if (!requestId || isNaN(requestId)) {
            return res.status(400).json({ error: "Invalid request ID" });
        }
        if (payment_method === 'wallet') {
            client = await pool.connect();
            await client.query("BEGIN");
            transactionStarted = true;
            const requestResult = await client.query(
                `SELECT * FROM cohost_requests
                 WHERE id = $1 AND guest_id = $2 AND status = 'pending'
                   AND payment_status IN ('pending', 'failed')
                   AND (mpesa_transaction_id IS NULL OR payment_status = 'failed')
                 FOR UPDATE`,
                [requestId, guestId]
            );
            if (requestResult.rowCount === 0) {
                await client.query("ROLLBACK");
                transactionStarted = false;
                return res.status(404).json({ error: "Unpaid co-post draft not found or payment already received" });
            }
            const request = requestResult.rows[0];
            const debit = await client.query(
                `UPDATE users SET credits = credits - $1
                 WHERE id = $2 AND credits >= $1
                 RETURNING credits`,
                [request.price, guestId]
            );
            if (debit.rowCount === 0) {
                await client.query("ROLLBACK");
                transactionStarted = false;
                return res.status(400).json({ error: "Insufficient purchased credits", required: request.price });
            }

            const txId = `CHPAY-${requestId}-${Date.now()}`;
            await client.query(
                `INSERT INTO transactions (creator_id, type, amount, status, transaction_id, description)
                 VALUES ($1, 'cohost_payment', $2, 'completed', $3, $4)`,
                [guestId, -request.price, txId, `Co-post payment to host #${request.host_id} for request #${requestId}`]
            );
            await client.query(
                `UPDATE cohost_requests
                 SET status = 'pending_approval', payment_status = 'held', payment_method = 'wallet',
                     payment_reference = $2, expires_at = NOW() + INTERVAL '24 hours'
                 WHERE id = $1`,
                [requestId, txId]
            );
            await client.query("COMMIT");
            transactionStarted = false;
            client.release();
            client = null;
            await createNotification(
                request.host_id,
                'cohost_request_received',
                'Paid Co-Post Awaiting Review',
                `A guest paid Kes. ${request.price}. Review the co-post within 24 hours.`,
                { requestId: Number(requestId), guestId, expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString() }
            );
            res.json({
                message: "Payment held in escrow. The host has 24 hours to review your co-post.",
                status: "pending_approval"
            });

        } else if (payment_method === 'mpesa') {
            if (!phoneNumber || !/^254\d{9}$/.test(phoneNumber)) {
                return res.status(400).json({ error: "Invalid phone number. Must be in 254XXXXXXXXX format" });
            }
            const reservation = await pool.query(
                `UPDATE cohost_requests
                 SET mpesa_transaction_id = $3, mpesa_phone = $4, payment_method = 'mpesa', payment_status = 'pending'
                 WHERE id = $1 AND guest_id = $2 AND status = 'pending'
                   AND payment_status IN ('pending', 'failed')
                   AND (mpesa_transaction_id IS NULL OR payment_status = 'failed')
                 RETURNING *`,
                [requestId, guestId, `CHINIT-${requestId}-${Date.now()}`, phoneNumber]
            );
            if (reservation.rowCount === 0) {
                return res.status(404).json({ error: "Unpaid co-post draft not found or payment already received" });
            }
            const request = reservation.rows[0];

            const token = await getAccessToken();
            const timestamp = new Date().toISOString().replace(/[^0-9]/g, '').slice(0, -3);
            const password = Buffer.from(`${process.env.PAYBILL_NUMBER}${process.env.PASSKEY}${timestamp}`).toString('base64');

            const response = await axios.post(
                process.env.MPESA_ENV === 'production'
                    ? 'https://api.safaricom.co.ke/mpesa/stkpush/v1/processrequest'
                    : 'https://sandbox.safaricom.co.ke/mpesa/stkpush/v1/processrequest',
                {
                    BusinessShortCode: process.env.PAYBILL_NUMBER,
                    Password: password,
                    Timestamp: timestamp,
                    TransactionType: 'CustomerPayBillOnline',
                    Amount: request.price,
                    PartyA: phoneNumber,
                    PartyB: process.env.PAYBILL_NUMBER,
                    PhoneNumber: phoneNumber,
                    CallBackURL: `${apiBaseUrl}/api/mpesa/callback_cohost`,
                    AccountReference: `MPP_CoHost_${requestId}`,
                    TransactionDesc: 'MyPaidPost Co-Host Payment'
                },
                { headers: { Authorization: `Bearer ${token}` } }
            );

            if (!response.data?.CheckoutRequestID) {
                throw new Error(response.data?.ResponseDescription || "M-Pesa did not return a checkout request ID");
            }

            const checkoutSaved = await pool.query(
                `UPDATE cohost_requests
                 SET mpesa_transaction_id = $1
                 WHERE id = $2 AND status = 'pending' AND payment_status = 'pending'`,
                [response.data.CheckoutRequestID, requestId]
            );
            if (checkoutSaved.rowCount === 0) {
                throw new Error("Payment request changed before the M-Pesa checkout reference was saved");
            }

            res.json({ success: true, message: "M-Pesa payment initiated. The 24-hour review window starts after payment confirmation.", data: response.data });
        } else {
            return res.status(400).json({ error: "Invalid payment method. Use 'wallet' or 'mpesa'" });
        }
    } catch (error) {
        if (transactionStarted && client) await client.query("ROLLBACK").catch(() => {});
        if (req.body.payment_method === "mpesa" && req.body.requestId) {
            await pool.query(
                `UPDATE cohost_requests
                 SET payment_status = 'failed', mpesa_transaction_id = NULL
                 WHERE id = $1 AND guest_id = $2 AND status = 'pending'
                   AND mpesa_transaction_id LIKE 'CHINIT-%'`,
                [req.body.requestId, req.user.id]
            ).catch((updateError) => console.error("Reset failed co-host STK reservation error:", updateError));
        }
        console.error("Cohost payment error:", error);
        res.status(500).json({ error: "Payment failed", details: error.message });
    } finally {
        if (client) client.release();
    }
});

// POST /api/mpesa/callback_cohost — M-Pesa callback for co-host payments
app.post("/api/mpesa/callback_cohost", async (req, res) => {
    let client;
    let transactionStarted = false;
    try {
        console.log("📥 Co-host M-Pesa callback:", JSON.stringify(req.body, null, 2));

        const stkCallback = req.body.Body?.stkCallback;
        if (!stkCallback || typeof stkCallback.ResultCode === 'undefined') {
            return res.status(400).json({ error: "Invalid callback data" });
        }

        const { ResultCode, CheckoutRequestID, CallbackMetadata } = stkCallback;
        const transactionId = CallbackMetadata?.Item?.find(item => item.Name === 'MpesaReceiptNumber')?.Value || null;

        // Find the co-host request
        const requestResult = await pool.query(
            `SELECT * FROM cohost_requests WHERE mpesa_transaction_id = $1`,
            [CheckoutRequestID]
        );

        if (requestResult.rowCount === 0) {
            console.error("No matching co-host request for CheckoutRequestID:", CheckoutRequestID);
            return res.sendStatus(200);
        }

        const request = requestResult.rows[0];
        client = await pool.connect();
        await client.query("BEGIN");
        transactionStarted = true;
        const locked = await client.query(
            `SELECT * FROM cohost_requests WHERE id = $1 FOR UPDATE`,
            [request.id]
        );
        const current = locked.rows[0];
        if (current.status !== "pending" || current.payment_status !== "pending") {
            await client.query("COMMIT");
            transactionStarted = false;
            return res.sendStatus(200);
        }

        if (ResultCode === 0) {
            const txId = transactionId || `CHMPESA-${current.id}-${Date.now()}`;
            await client.query(
                `INSERT INTO transactions (creator_id, type, amount, status, transaction_id, description)
                 VALUES ($1, 'cohost_payment', $2, 'completed', $3, $4)`,
                [current.guest_id, -current.price, txId, `M-Pesa co-post payment to host #${current.host_id} for request #${current.id}`]
            );
            await client.query(
                `UPDATE cohost_requests
                 SET status = 'pending_approval', payment_status = 'held', payment_reference = $1,
                     expires_at = NOW() + INTERVAL '24 hours'
                 WHERE id = $2`,
                [txId, current.id]
            );
            await client.query("COMMIT");
            transactionStarted = false;
            await createNotification(
                current.host_id,
                'cohost_request_received',
                'Paid Co-Post Awaiting Review',
                `A guest paid Kes. ${current.price}. Review the co-post within 24 hours.`,
                { requestId: current.id, guestId: current.guest_id }
            );
        } else {
            await client.query(
                `UPDATE cohost_requests SET payment_status = 'failed', mpesa_transaction_id = NULL
                 WHERE id = $1`,
                [current.id]
            );
            await client.query("COMMIT");
            transactionStarted = false;
            await createNotification(current.guest_id, 'cohost_payment_failed', 'Co-Post Payment Failed',
                "Your M-Pesa payment did not complete. You can retry payment.", { requestId: current.id });
        }

        res.sendStatus(200);
    } catch (error) {
        if (transactionStarted && client) await client.query("ROLLBACK").catch(() => {});
        console.error("Co-host M-Pesa callback error:", error);
        res.status(500).json({ error: "Callback processing failed" });
    } finally {
        if (client) client.release();
    }
});

// GET /api/cohost/daily-count/:hostId — Check how many co-posts host has approved today
app.get("/api/cohost/daily-count/:hostId", authenticateToken, requireAccountType("creator"), async (req, res) => {
    try {
        const { hostId } = req.params;
        const result = await pool.query(
            `SELECT COUNT(*) as count FROM cohost_requests
             WHERE host_id = $1 AND status = 'published'
               AND reviewed_at >= NOW() - INTERVAL '24 hours'`,
            [hostId]
        );
        const maxDaily = 5;
        const count = parseInt(result.rows[0].count);

        res.json({ count, maxDaily, remaining: Math.max(0, maxDaily - count) });
    } catch (error) {
        console.error("Daily count error:", error);
        res.status(500).json({ error: "Failed to fetch daily count" });
    }
});

// ==========================================
// BUSINESS / SPONSOR CAMPAIGNS API (ESCROW)
// ==========================================

// POST /api/campaigns — Business creates a campaign & deposits into Escrow
app.post("/api/campaigns", authenticateToken, requireAccountType("business"), async (req, res) => {
    try {
        const businessId = req.user.id;
        const { title, description, budget, deliverables, deadline, payment_method, phoneNumber } = req.body;

        if (!title || !description) {
            return res.status(400).json({ error: "Title and description are required" });
        }
        const parsedBudget = parseInt(budget);
        if (isNaN(parsedBudget) || parsedBudget <= 0) {
            return res.status(400).json({ error: "Valid budget amount is required" });
        }

        // Check wallet balance if payment_method is wallet
        if (payment_method === 'wallet') {
            const userRes = await pool.query(`SELECT credits FROM users WHERE id = $1`, [businessId]);
            const credits = parseInt(userRes.rows[0]?.credits || 0);
            if (credits < parsedBudget) {
                return res.status(400).json({
                    error: "Insufficient wallet balance to fund campaign escrow",
                    required: parsedBudget,
                    available: credits
                });
            }

            await pool.query("BEGIN");

            // Deduct from business user
            await pool.query(`UPDATE users SET credits = credits - $1 WHERE id = $2`, [parsedBudget, businessId]);

            // Create campaign in 'open' status with escrow 'deposited'
            const result = await pool.query(
                `INSERT INTO campaigns (business_id, title, description, budget, deliverables, deadline, status, escrow_amount, escrow_status, payment_method)
                 VALUES ($1, $2, $3, $4, $5, $6, 'open', $7, 'deposited', 'wallet')
                 RETURNING *`,
                [businessId, title, description, parsedBudget, deliverables || null, deadline || null, parsedBudget]
            );

            // Record transaction
            await pool.query(
                `INSERT INTO transactions (creator_id, type, amount, status, transaction_id, description)
                 VALUES ($1, 'escrow_deposit', $2, 'completed', $3, $4)`,
                [businessId, -parsedBudget, `ESC-${result.rows[0].id}-${Date.now()}`, `Escrow deposit for campaign #${result.rows[0].id}: ${title}`]
            );

            await pool.query("COMMIT");

            res.status(201).json({
                message: "Campaign created and funds placed in escrow",
                campaign: result.rows[0]
            });
        } else if (payment_method === 'mpesa') {
            // M-Pesa STK push for escrow deposit (Supports 07..., 01..., 254..., +254...)
            let formattedPhone = phoneNumber ? String(phoneNumber).trim().replace(/[\s\-\+]/g, '') : '';
            if (/^0[71]\d{8}$/.test(formattedPhone)) {
                formattedPhone = '254' + formattedPhone.substring(1);
            }
            if (!/^254[71]\d{8}$/.test(formattedPhone)) {
                return res.status(400).json({ error: "Invalid Kenyan phone number. Use format 07XXXXXXXX, 01XXXXXXXX, or 254XXXXXXXXX" });
            }

            const token = await getAccessToken();
            const timestamp = new Date().toISOString().replace(/[^0-9]/g, '').slice(0, -3);
            const password = Buffer.from(`${process.env.PAYBILL_NUMBER}${process.env.PASSKEY}${timestamp}`).toString('base64');

            // Create campaign in pending status (Must NOT be listed publicly until escrow deposit is verified)
            const campaignResult = await pool.query(
                `INSERT INTO campaigns (business_id, title, description, budget, deliverables, deadline, status, escrow_amount, escrow_status, payment_method)
                 VALUES ($1, $2, $3, $4, $5, $6, 'pending_deposit', $7, 'pending_deposit', 'mpesa')
                 RETURNING *`,
                [businessId, title, description, parsedBudget, deliverables || null, deadline || null, parsedBudget]
            );

            const campaignId = campaignResult.rows[0].id;

            const response = await axios.post(
                process.env.MPESA_ENV === 'production'
                    ? 'https://api.safaricom.co.ke/mpesa/stkpush/v1/processrequest'
                    : 'https://sandbox.safaricom.co.ke/mpesa/stkpush/v1/processrequest',
                {
                    BusinessShortCode: process.env.PAYBILL_NUMBER,
                    Password: password,
                    Timestamp: timestamp,
                    TransactionType: 'CustomerPayBillOnline',
                    Amount: parsedBudget,
                    PartyA: formattedPhone,
                    PartyB: process.env.PAYBILL_NUMBER,
                    PhoneNumber: formattedPhone,
                    CallBackURL: `${apiBaseUrl}/api/mpesa/callback`,
                    AccountReference: `MPP_Camp_${campaignId}`,
                    TransactionDesc: 'MyPaidPost Campaign Escrow'
                },
                { headers: { Authorization: `Bearer ${token}` } }
            );

            await pool.query(
                `UPDATE campaigns SET mpesa_transaction_id = $1 WHERE id = $2`,
                [response.data.CheckoutRequestID, campaignId]
            );

            res.status(201).json({
                message: "STK push sent! Please enter your PIN on your phone to complete escrow deposit.",
                campaign: campaignResult.rows[0],
                stk: response.data
            });
        } else {
            return res.status(400).json({ error: "Invalid payment method. Choose 'wallet' or 'mpesa'" });
        }
    } catch (error) {
        await pool.query("ROLLBACK").catch(() => {});
        console.error("Create campaign error:", error);
        res.status(500).json({ error: "Failed to create campaign", details: error.message });
    }
});

// GET /api/campaigns — Creators browse open available campaigns
app.get("/api/campaigns", authenticateToken, requireAccountType("creator"), async (req, res) => {
    try {
        const { limit = 30, offset = 0, status = 'open' } = req.query;

        const result = await pool.query(
            `SELECT c.*, u.name as business_name, bp.logo_url as business_logo, bp.industry,
                    (SELECT COUNT(*) FROM campaign_proposals WHERE campaign_id = c.id) as proposals_count
             FROM campaigns c
             JOIN users u ON c.business_id = u.id
             LEFT JOIN business_profiles bp ON c.business_id = bp.user_id
             WHERE ($1 = 'all' OR c.status = $1) AND c.escrow_status = 'deposited'
             ORDER BY c.created_at DESC
             LIMIT $2 OFFSET $3`,
            [status, parseInt(limit), parseInt(offset)]
        );

        res.json({ campaigns: result.rows });
    } catch (error) {
        console.error("Fetch campaigns error:", error);
        res.status(500).json({ error: "Failed to fetch campaigns" });
    }
});

// GET /api/campaigns/:id — Single campaign detail with proposals & ratings
app.get("/api/campaigns/:id", authenticateToken, requireAccountType("creator", "business"), async (req, res) => {
    try {
        const { id } = req.params;
        const userId = req.user.id;

        const campaignResult = await pool.query(
            `SELECT c.*, u.name as business_name, bp.logo_url as business_logo, bp.website, bp.industry
             FROM campaigns c
             JOIN users u ON c.business_id = u.id
             LEFT JOIN business_profiles bp ON c.business_id = bp.user_id
             WHERE c.id = $1`,
            [id]
        );

        if (campaignResult.rowCount === 0) {
            return res.status(404).json({ error: "Campaign not found" });
        }

        const campaign = campaignResult.rows[0];

        // Fetch proposals (all if business owner, otherwise only user's proposal)
        let proposals = [];
        if (campaign.business_id === userId) {
            const propRes = await pool.query(
                `SELECT cp.*, u.name as creator_name, cpage.profile_image as creator_avatar, u.badge_level
                 FROM campaign_proposals cp
                 JOIN users u ON cp.creator_id = u.id
                 LEFT JOIN creators_page cpage ON cp.creator_id = cpage.user_id
                 WHERE cp.campaign_id = $1
                 ORDER BY cp.submitted_at DESC`,
                [id]
            );
            proposals = propRes.rows;
        } else {
            const userProp = await pool.query(
                `SELECT * FROM campaign_proposals WHERE campaign_id = $1 AND creator_id = $2`,
                [id, userId]
            );
            proposals = userProp.rows;
        }

        // Fetch ratings
        const ratingsResult = await pool.query(
            `SELECT cr.*, u.name as rater_name
             FROM campaign_ratings cr
             JOIN users u ON cr.rater_id = u.id
             WHERE cr.campaign_id = $1`,
            [id]
        );

        res.json({
            campaign,
            proposals,
            ratings: ratingsResult.rows
        });
    } catch (error) {
        console.error("Fetch campaign detail error:", error);
        res.status(500).json({ error: "Failed to fetch campaign detail" });
    }
});

// GET /api/business/campaigns — Business views all their created campaigns
app.get("/api/business/campaigns", authenticateToken, requireAccountType("business"), async (req, res) => {
    try {
        const businessId = req.user.id;
        const result = await pool.query(
            `SELECT c.*,
                    (SELECT COUNT(*) FROM campaign_proposals WHERE campaign_id = c.id) as proposals_count
             FROM campaigns c
             WHERE c.business_id = $1
             ORDER BY c.created_at DESC`,
            [businessId]
        );
        res.json({ campaigns: result.rows });
    } catch (error) {
        console.error("Fetch business campaigns error:", error);
        res.status(500).json({ error: "Failed to fetch campaigns" });
    }
});

// GET /api/creator/campaign-proposals — Creator views all their submitted proposals
app.get("/api/creator/campaign-proposals", authenticateToken, requireAccountType("creator"), async (req, res) => {
    try {
        const creatorId = req.user.id;
        const result = await pool.query(
            `SELECT cp.*, c.title as campaign_title, c.budget, c.status as campaign_status, c.deadline,
                    u.name as business_name
             FROM campaign_proposals cp
             JOIN campaigns c ON cp.campaign_id = c.id
             JOIN users u ON c.business_id = u.id
             WHERE cp.creator_id = $1
             ORDER BY cp.submitted_at DESC`,
            [creatorId]
        );
        res.json({ proposals: result.rows });
    } catch (error) {
        console.error("Fetch creator proposals error:", error);
        res.status(500).json({ error: "Failed to fetch proposals" });
    }
});

// POST /api/campaigns/:id/proposals — Creator submits proposal (enforces 5 purchased credits deduction)
app.post("/api/campaigns/:id/proposals", authenticateToken, requireAccountType("creator"), async (req, res) => {
    try {
        const creatorId = req.user.id;
        const campaignId = req.params.id;
        const { pitch, content_sample, proposed_price } = req.body;

        // Verify campaign is open
        const campRes = await pool.query(`SELECT * FROM campaigns WHERE id = $1 AND status = 'open'`, [campaignId]);
        if (campRes.rowCount === 0) {
            return res.status(400).json({ error: "Campaign is not open for proposals" });
        }
        const campaign = campRes.rows[0];

        // Check for existing proposal
        const existing = await pool.query(
            `SELECT id FROM campaign_proposals WHERE campaign_id = $1 AND creator_id = $2`,
            [campaignId, creatorId]
        );
        if (existing.rowCount > 0) {
            return res.status(400).json({ error: "You have already submitted a proposal for this campaign" });
        }

        // SPEC REQUIREMENT: Uses 5 PURCHASED credits (free credits cannot be used)
        const userRes = await pool.query(`SELECT credits FROM users WHERE id = $1`, [creatorId]);
        const purchasedCredits = parseInt(userRes.rows[0]?.credits || 0);

        if (purchasedCredits < 5) {
            return res.status(400).json({
                error: "Submitting a proposal requires 5 purchased credits. Free credits cannot be used.",
                availablePurchasedCredits: purchasedCredits,
                required: 5
            });
        }

        await pool.query("BEGIN");

        // Deduct 5 purchased credits
        await pool.query(`UPDATE users SET credits = credits - 5 WHERE id = $1`, [creatorId]);

        // Log credit transaction
        await pool.query(
            `INSERT INTO credit_transactions (user_id, amount, type, description)
             VALUES ($1, -5, 'campaign_proposal', $2)`,
            [creatorId, `Proposal fee (5 credits) for campaign #${campaignId}`]
        );

        // Insert proposal
        const proposalResult = await pool.query(
            `INSERT INTO campaign_proposals (campaign_id, creator_id, pitch, content_sample, proposed_price, status, credits_spent)
             VALUES ($1, $2, $3, $4, $5, 'pending', 5)
             RETURNING *`,
            [campaignId, creatorId, pitch || null, content_sample || null, proposed_price || campaign.budget]
        );

        await pool.query("COMMIT");

        // Get creator name for notification
        const creatorInfo = await pool.query(`SELECT name FROM users WHERE id = $1`, [creatorId]);
        const creatorName = creatorInfo.rows[0]?.name || 'A creator';

        // Notify business owner
        await createNotification(
            campaign.business_id,
            'campaign_proposal_received',
            'New Campaign Proposal!',
            `${creatorName} submitted a proposal for your campaign "${campaign.title}"`,
            { campaignId: parseInt(campaignId), proposalId: proposalResult.rows[0].id }
        );

        res.status(201).json({
            message: "Proposal submitted successfully! 5 credits deducted.",
            proposal: proposalResult.rows[0]
        });
    } catch (error) {
        await pool.query("ROLLBACK").catch(() => {});
        console.error("Submit proposal error:", error);
        res.status(500).json({ error: "Failed to submit proposal", details: error.message });
    }
});

// PUT /api/campaigns/:id/proposals/:proposalId/accept — Brand accepts proposal
app.put("/api/campaigns/:id/proposals/:proposalId/accept", authenticateToken, requireAccountType("business"), async (req, res) => {
    try {
        const businessId = req.user.id;
        const { id: campaignId, proposalId } = req.params;

        const campRes = await pool.query(`SELECT * FROM campaigns WHERE id = $1 AND business_id = $2`, [campaignId, businessId]);
        if (campRes.rowCount === 0) return res.status(403).json({ error: "Unauthorized" });

        await pool.query("BEGIN");

        // Accept this proposal
        await pool.query(`UPDATE campaign_proposals SET status = 'accepted', reviewed_at = NOW() WHERE id = $1`, [proposalId]);

        // Reject other pending proposals
        await pool.query(
            `UPDATE campaign_proposals SET status = 'rejected', reviewed_at = NOW() WHERE campaign_id = $1 AND id != $2 AND status = 'pending'`,
            [campaignId, proposalId]
        );

        // Update campaign status
        await pool.query(
            `UPDATE campaigns SET status = 'in_progress', selected_proposal_id = $1 WHERE id = $2`,
            [proposalId, campaignId]
        );

        await pool.query("COMMIT");

        // Get creator ID to notify
        const prop = await pool.query(`SELECT creator_id FROM campaign_proposals WHERE id = $1`, [proposalId]);
        if (prop.rowCount > 0) {
            await createNotification(
                prop.rows[0].creator_id,
                'campaign_proposal_accepted',
                'Proposal Accepted!',
                `Your proposal for campaign "${campRes.rows[0].title}" was accepted! You can now create and deliver your post.`,
                { campaignId: parseInt(campaignId), proposalId: parseInt(proposalId) }
            );
        }

        res.json({ message: "Proposal accepted! Campaign is now in progress." });
    } catch (error) {
        await pool.query("ROLLBACK").catch(() => {});
        console.error("Accept proposal error:", error);
        res.status(500).json({ error: "Failed to accept proposal" });
    }
});

// PUT /api/campaigns/:id/proposals/:proposalId/reject — Brand rejects proposal
app.put("/api/campaigns/:id/proposals/:proposalId/reject", authenticateToken, requireAccountType("business"), async (req, res) => {
    try {
        const businessId = req.user.id;
        const { id: campaignId, proposalId } = req.params;

        const campRes = await pool.query(`SELECT * FROM campaigns WHERE id = $1 AND business_id = $2`, [campaignId, businessId]);
        if (campRes.rowCount === 0) return res.status(403).json({ error: "Unauthorized" });

        await pool.query(
            `UPDATE campaign_proposals SET status = 'rejected', reviewed_at = NOW() WHERE id = $1`,
            [proposalId]
        );

        const prop = await pool.query(`SELECT creator_id FROM campaign_proposals WHERE id = $1`, [proposalId]);
        if (prop.rowCount > 0) {
            await createNotification(
                prop.rows[0].creator_id,
                'campaign_proposal_rejected',
                'Proposal Declined',
                `Your proposal for campaign "${campRes.rows[0].title}" was not selected.`,
                { campaignId: parseInt(campaignId) }
            );
        }

        res.json({ message: "Proposal rejected" });
    } catch (error) {
        console.error("Reject proposal error:", error);
        res.status(500).json({ error: "Failed to reject proposal" });
    }
});

// PUT /api/campaigns/:id/deliver — Creator delivers campaign post
app.put("/api/campaigns/:id/deliver", authenticateToken, requireAccountType("creator"), async (req, res) => {
    try {
        const creatorId = req.user.id;
        const campaignId = req.params.id;
        const { delivery_notes, title, caption, images, video_url } = req.body;

        const propRes = await pool.query(
            `SELECT cp.*, c.business_id, c.title as campaign_title
             FROM campaign_proposals cp
             JOIN campaigns c ON cp.campaign_id = c.id
             WHERE cp.campaign_id = $1 AND cp.creator_id = $2 AND cp.status = 'accepted'`,
            [campaignId, creatorId]
        );

        if (propRes.rowCount === 0) {
            return res.status(400).json({ error: "No active accepted proposal found for this campaign" });
        }

        const proposal = propRes.rows[0];

        // Create the deliverable post
        const postResult = await pool.query(
            `INSERT INTO posts (user_id, type, title, caption, images, video_url, is_copost, cohost_host_id, status, is_draft)
             VALUES ($1, 'image', $2, $3, $4, $5, TRUE, $6, 'approved', FALSE)
             RETURNING id`,
            [creatorId, title || proposal.campaign_title, caption || delivery_notes || '',
             JSON.stringify(images || []), video_url || null, proposal.business_id]
        );

        // Update proposal status to delivered
        await pool.query(
            `UPDATE campaign_proposals 
             SET status = 'delivered', delivered_at = NOW(), delivery_notes = $1, post_id = $2
             WHERE id = $3`,
            [delivery_notes || null, postResult.rows[0].id, proposal.id]
        );

        // Notify brand
        await createNotification(
            proposal.business_id,
            'campaign_delivered',
            'Campaign Deliverable Ready for Review!',
            `The creator has delivered the post for "${proposal.campaign_title}". Review and release escrow.`,
            { campaignId: parseInt(campaignId), proposalId: proposal.id, postId: postResult.rows[0].id }
        );

        res.json({ message: "Deliverable marked as ready for review!", postId: postResult.rows[0].id });
    } catch (error) {
        console.error("Deliver campaign error:", error);
        res.status(500).json({ error: "Failed to submit delivery", details: error.message });
    }
});

// PUT /api/campaigns/:id/approve-delivery — Brand approves deliverable -> releases Escrow
app.put("/api/campaigns/:id/approve-delivery", authenticateToken, requireAccountType("business"), async (req, res) => {
    try {
        const businessId = req.user.id;
        const campaignId = req.params.id;

        const campRes = await pool.query(
            `SELECT c.*, cp.creator_id, cp.proposed_price, cp.id as proposal_id
             FROM campaigns c
             JOIN campaign_proposals cp ON c.selected_proposal_id = cp.id
             WHERE c.id = $1 AND c.business_id = $2 AND cp.status = 'delivered'`,
            [campaignId, businessId]
        );

        if (campRes.rowCount === 0) {
            return res.status(400).json({ error: "Campaign not ready for escrow release or not authorized" });
        }

        const campaign = campRes.rows[0];
        const payoutAmount = campaign.escrow_amount || campaign.budget;
        const creatorId = campaign.creator_id;

        await pool.query("BEGIN");

        // Release escrow: 70% to creator, 15% to host's referrer, 15% platform
        const creatorCut = Math.floor(payoutAmount * 0.70);
        let referrerCut = 0;
        let platformCut = Math.floor(payoutAmount * 0.15);

        const hostResult = await pool.query(`SELECT referred_by FROM users WHERE id = $1`, [creatorId]);
        const referrerId = hostResult.rows[0]?.referred_by || null;

        if (referrerId) {
            const referrerActive = await isCreatorActive(referrerId);
            if (referrerActive) {
                referrerCut = Math.floor(payoutAmount * 0.15);
                platformCut = payoutAmount - creatorCut - referrerCut;
            } else {
                platformCut = payoutAmount - creatorCut;
            }
        } else {
            platformCut = payoutAmount - creatorCut;
        }

        // Credit creator's wallet
        await pool.query(`UPDATE users SET credits = credits + $1 WHERE id = $2`, [creatorCut, creatorId]);

        // Record creator earning transaction
        const txId = `ESC-REL-${campaignId}-${Date.now()}`;
        await pool.query(
            `INSERT INTO transactions (creator_id, type, amount, status, transaction_id, description)
             VALUES ($1, 'escrow_release', $2, 'completed', $3, $4)`,
            [creatorId, creatorCut, txId, `Campaign sponsorship payout for #${campaignId}`]
        );

        // Credit referrer if applicable
        if (referrerId && referrerCut > 0) {
            await pool.query(`UPDATE users SET credits = credits + $1 WHERE id = $2`, [referrerCut, referrerId]);
            await pool.query(
                `INSERT INTO transactions (creator_id, type, amount, status, transaction_id, description)
                 VALUES ($1, 'cohost_referrer_earning', $2, 'completed', $3, $4)`,
                [referrerId, referrerCut, `ESCR-${txId}`, `Campaign referral commission from creator #${creatorId}`]
            );
        }

        // Update campaign status
        await pool.query(
            `UPDATE campaigns SET status = 'completed', escrow_status = 'released' WHERE id = $1`,
            [campaignId]
        );

        // Update proposal status
        await pool.query(
            `UPDATE campaign_proposals SET status = 'completed' WHERE id = $1`,
            [campaign.proposal_id]
        );

        await pool.query("COMMIT");

        // Notify creator
        await createNotification(
            creatorId,
            'escrow_released',
            'Payment Released!',
            `The brand approved your delivery for "${campaign.title}". Kes. ${creatorCut.toLocaleString()} has been credited to your wallet.`,
            { campaignId: parseInt(campaignId), amount: creatorCut }
        );

        res.json({ message: "Delivery approved and escrow released to creator!", creatorPayout: creatorCut });
    } catch (error) {
        await pool.query("ROLLBACK").catch(() => {});
        console.error("Approve delivery error:", error);
        res.status(500).json({ error: "Failed to release escrow", details: error.message });
    }
});

// POST /api/campaigns/:id/rate — Rate & review the other party
app.post("/api/campaigns/:id/rate", authenticateToken, requireAccountType("creator", "business"), async (req, res) => {
    try {
        const raterId = req.user.id;
        const campaignId = req.params.id;
        const { rating, review } = req.body;

        const parsedRating = parseInt(rating);
        if (isNaN(parsedRating) || parsedRating < 1 || parsedRating > 5) {
            return res.status(400).json({ error: "Rating must be between 1 and 5" });
        }

        const campRes = await pool.query(
            `SELECT c.business_id, cp.creator_id
             FROM campaigns c
             JOIN campaign_proposals cp ON c.selected_proposal_id = cp.id
             WHERE c.id = $1 AND c.status = 'completed'`,
            [campaignId]
        );

        if (campRes.rowCount === 0) {
            return res.status(400).json({ error: "Completed campaign not found" });
        }

        const { business_id, creator_id } = campRes.rows[0];
        let ratedId = null;

        if (raterId === business_id) {
            ratedId = creator_id;
        } else if (raterId === creator_id) {
            ratedId = business_id;
        } else {
            return res.status(403).json({ error: "You are not a participant in this campaign" });
        }

        const result = await pool.query(
            `INSERT INTO campaign_ratings (campaign_id, rater_id, rated_id, rating, review)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (campaign_id, rater_id, rated_id) DO UPDATE SET rating = $4, review = $5
             RETURNING *`,
            [campaignId, raterId, ratedId, parsedRating, review || null]
        );

        res.json({ message: "Rating submitted successfully", rating: result.rows[0] });
    } catch (error) {
        console.error("Rate campaign error:", error);
        res.status(500).json({ error: "Failed to submit rating" });
    }
});

// ========== NOTIFICATIONS API ==========

// GET /api/notifications — Fetch user's notifications
app.get("/api/notifications", authenticateToken, async (req, res) => {
    try {
        const userId = req.user.id;
        const { limit = 30, offset = 0, unread_only = 'false' } = req.query;

        let query = `SELECT * FROM notifications WHERE user_id = $1`;
        const params = [userId];

        if (unread_only === 'true') {
            query += ` AND read = FALSE`;
        }

        query += ` ORDER BY created_at DESC LIMIT $${params.length + 1} OFFSET $${params.length + 2}`;
        params.push(parseInt(limit), parseInt(offset));

        const result = await pool.query(query, params);

        // Get unread count
        const unreadResult = await pool.query(
            `SELECT COUNT(*) as count FROM notifications WHERE user_id = $1 AND read = FALSE`,
            [userId]
        );

        res.json({
            notifications: result.rows,
            unreadCount: parseInt(unreadResult.rows[0].count)
        });
    } catch (error) {
        console.error("Fetch notifications error:", error);
        res.status(500).json({ error: "Failed to fetch notifications" });
    }
});

// PUT /api/notifications/:id/read — Mark a notification as read
app.put("/api/notifications/:id/read", authenticateToken, async (req, res) => {
    try {
        await pool.query(
            `UPDATE notifications SET read = TRUE WHERE id = $1 AND user_id = $2`,
            [req.params.id, req.user.id]
        );
        res.json({ message: "Notification marked as read" });
    } catch (error) {
        console.error("Mark notification read error:", error);
        res.status(500).json({ error: "Failed to update notification" });
    }
});

// PUT /api/notifications/read-all — Mark all notifications as read
app.put("/api/notifications/read-all", authenticateToken, async (req, res) => {
    try {
        await pool.query(
            `UPDATE notifications SET read = TRUE WHERE user_id = $1 AND read = FALSE`,
            [req.user.id]
        );
        res.json({ message: "All notifications marked as read" });
    } catch (error) {
        console.error("Mark all notifications read error:", error);
        res.status(500).json({ error: "Failed to update notifications" });
    }
});

// ========== CO-HOST AUTO-EXPIRY CRON ==========

// Check every minute so the paid 24-hour review deadline is enforced promptly.
cron.schedule('* * * * *', async () => {
    try {
        const result = await pool.query(`
            UPDATE cohost_requests SET status = 'expired', reviewed_at = NOW()
            WHERE status = 'pending_approval' AND payment_status = 'held' AND expires_at <= NOW()
            RETURNING id, guest_id, host_id
        `);

        if (result.rowCount > 0) {
            console.log(`⏰ Expired ${result.rowCount} co-host request(s)`);
            for (const req of result.rows) {
                let refundStatus = "failed";
                try {
                    const refund = await refundCohostRequest(req.id);
                    refundStatus = refund.status;
                } catch (error) {
                    console.error(`Co-host timeout refund failed for request #${req.id}:`, error);
                }
                await createNotification(
                    req.guest_id,
                    'cohost_request_expired',
                    'Co-Post Request Expired',
                    refundStatus === "refunded"
                        ? 'The host did not respond within 24 hours. Your payment has been refunded.'
                        : 'The host did not respond within 24 hours. Your refund is being processed.',
                    { requestId: req.id, hostId: req.host_id, refundStatus }
                );
            }
        }

        const failedRefunds = await pool.query(
            `SELECT id FROM cohost_requests
             WHERE status IN ('rejected', 'expired') AND payment_status = 'held'
             ORDER BY reviewed_at NULLS FIRST LIMIT 25`
        );
        for (const request of failedRefunds.rows) {
            try {
                await refundCohostRequest(request.id);
            } catch (error) {
                console.error(`Co-host refund retry failed for request #${request.id}:`, error);
            }
        }
    } catch (error) {
        console.error('❌ Co-host auto-expiry cron error:', error);
    }
});

// app.listen(port, () => {
//     console.log(`🚀 Server running on port ${port}`);
// });

// After create HTTP server if not already (replace app.listen with this)
const server = require('http').createServer(app);
const io = new Server(server, {
    cors: { origin: '*' }  // Adjust for production (e.g., your frontend URL)
});
global.io = io; // Expose io instance to REST routes

server.listen(port, () => console.log(`🚀 Server running on port ${port}`));

// Add this before io setup
app.get('/users/search', authenticateToken, async (req, res) => {
    const { query } = req.query;
    if (!query) return res.status(400).json({ error: 'Query required' });
    try {
        const result = await pool.query(
            `SELECT id, name, (SELECT profile_image FROM creators_page WHERE user_id = users.id) AS profile_image 
             FROM users WHERE name ILIKE $1 AND id != $2 LIMIT 10`,
            [`%${query}%`, req.user.id]  // Exclude self
        );
        res.json(result.rows);
    } catch (error) {
        console.error('User search error:', error);
        res.status(500).json({ error: 'Search failed' });
    }
});

// Socket.io auth middleware (using your JWT)
io.use((socket, next) => {
    const token = socket.handshake.auth.token;
    if (!token) return next(new Error('Authentication required'));
    jwt.verify(token, secretKey, (err, user) => {
        if (err) return next(new Error('Invalid token'));
        socket.user = user;  // Attach user to socket
        next();
    });
});

// Socket.io connection handler
io.on('connection', (socket) => {
    console.log(`User ${socket.user.id} connected`);
    socket.join(`user:${socket.user.id}`);  // User-specific room for private messages

    // Presence (basic online/offline)
    io.emit('user:online', { userId: socket.user.id });
    socket.on('disconnect', () => {
        io.emit('user:offline', { userId: socket.user.id });
    });

    // Typing indicator
    socket.on('typing', ({ conversationId, isTyping }) => {
        socket.to(`conversation:${conversationId}`).emit('typing', { userId: socket.user.id, isTyping });
    });

    // Send message
    socket.on('send:message', async ({ conversationId, content }) => {
        if (!content.trim()) return socket.emit('error', { message: 'Empty message' });
        const sanitizedContent = xss(content);  // Sanitize

        try {
            // Validate conversation access
            const convoCheck = await pool.query(
                `SELECT id FROM conversations WHERE id = $1 AND (user1_id = $2 OR user2_id = $2)`,
                [conversationId, socket.user.id]
            );
            if (convoCheck.rowCount === 0) throw new Error('Unauthorized access');

            // Insert to DB
            const result = await pool.query(
                `INSERT INTO messages (conversation_id, sender_id, content) VALUES ($1, $2, $3) RETURNING *`,
                [conversationId, socket.user.id, sanitizedContent]
            );
            const message = result.rows[0];

            // Emit to conversation room (both users)
            io.to(`conversation:${conversationId}`).emit('new:message', message);

            // Optional: Send notification to recipient if offline
            // (Integrate with your notifications system here)
        } catch (error) {
            console.error('Send message error:', error);
            socket.emit('error', { message: error.message });
        }
    });

    // Read receipt
    socket.on('read:message', async ({ messageId, conversationId }) => {
        try {
            await pool.query(
                `UPDATE messages SET read_at = NOW(), status = 'read' WHERE id = $1 AND conversation_id = $2`,
                [messageId, conversationId]
            );
            socket.to(`conversation:${conversationId}`).emit('message:read', { messageId });
        } catch (error) {
            console.error('Read receipt error:', error);
        }
    });

    // Join conversation room (called from frontend on chat open)
    socket.on('join:conversation', ({ conversationId }) => {
        socket.join(`conversation:${conversationId}`);
    });

    // ==========================================
    // LIVE SESSIONS SIGNALING & REAL-TIME
    // ==========================================

    socket.on('live:join', async ({ sessionId }) => {
        socket.join(`live:${sessionId}`);
        
        // Count viewers in room
        const room = io.sockets.adapter.rooms.get(`live:${sessionId}`);
        // Subtract 1 if the host is also in the room, but simply using room.size is fine for MVP
        const viewerCount = room ? room.size : 0;
        
        // Update DB
        try {
            await pool.query(`UPDATE live_sessions SET viewers = $1 WHERE id = $2`, [viewerCount, sessionId]);
        } catch(e) { console.error("Error updating viewer count", e); }
        
        io.to(`live:${sessionId}`).emit('live:viewer_count_update', { viewers: viewerCount });
        
        // Emit to host that a new viewer joined so host can offer WebRTC connection
        socket.to(`live:${sessionId}`).emit('live:viewer_joined', { socketId: socket.id, userId: socket.user.id });
    });

    socket.on('live:leave', async ({ sessionId }) => {
        socket.leave(`live:${sessionId}`);
        const room = io.sockets.adapter.rooms.get(`live:${sessionId}`);
        const viewerCount = room ? room.size : 0;
        
        try {
            await pool.query(`UPDATE live_sessions SET viewers = $1 WHERE id = $2`, [viewerCount, sessionId]);
        } catch(e) { console.error("Error updating viewer count", e); }
        
        io.to(`live:${sessionId}`).emit('live:viewer_count_update', { viewers: viewerCount });
    });

    // Disconnect handling to update viewer counts if they don't explicitly leave
    socket.on('disconnecting', () => {
        // Iterate through rooms user was in, if it's a live room, emit count update
        for (const roomName of socket.rooms) {
            if (roomName.startsWith('live:')) {
                const sessionId = roomName.split(':')[1];
                const room = io.sockets.adapter.rooms.get(roomName);
                const viewerCount = room ? room.size - 1 : 0; // subtract 1 for the disconnecting user
                
                io.to(roomName).emit('live:viewer_count_update', { viewers: viewerCount });
            }
        }
    });

    // WebRTC Signaling
    socket.on('stream:offer', ({ targetSocketId, offer, sessionId }) => {
        // Host sends offer to a specific viewer
        io.to(targetSocketId).emit('stream:offer', {
            hostSocketId: socket.id,
            offer,
            sessionId
        });
    });

    socket.on('stream:answer', ({ targetSocketId, answer, sessionId }) => {
        // Viewer sends answer back to Host
        io.to(targetSocketId).emit('stream:answer', {
            viewerSocketId: socket.id,
            answer,
            sessionId
        });
    });

    socket.on('stream:ice-candidate', ({ targetSocketId, candidate, sessionId }) => {
        // Relay ICE candidates
        io.to(targetSocketId).emit('stream:ice-candidate', {
            senderSocketId: socket.id,
            candidate,
            sessionId
        });
    });
});

// ================== FOLLOWERS ENDPOINTS ==================

// POST /api/follow/:creatorIdentifier - Toggle follow status
app.post("/api/follow/:creatorIdentifier", authenticateToken, async (req, res) => {
    const followerId = req.user.id;
    const identifier = req.params.creatorIdentifier;
    
    let followingId;
    if (!isNaN(identifier)) {
        followingId = parseInt(identifier);
    } else {
        // Lookup by name
        const userRes = await pool.query("SELECT id FROM users WHERE name = $1 LIMIT 1", [identifier]);
        if (userRes.rowCount === 0) return res.status(404).json({ error: "Creator not found" });
        followingId = userRes.rows[0].id;
    }

    if (followerId === followingId) {
        return res.status(400).json({ error: "You cannot follow yourself" });
    }

    try {
        // Check if currently following
        const checkResult = await pool.query(
            "SELECT id FROM followers WHERE follower_id = $1 AND following_id = $2",
            [followerId, followingId]
        );

        let isFollowing = false;

        if (checkResult.rowCount > 0) {
            // Unfollow
            await pool.query(
                "DELETE FROM followers WHERE follower_id = $1 AND following_id = $2",
                [followerId, followingId]
            );
        } else {
            // Follow
            await pool.query(
                "INSERT INTO followers (follower_id, following_id) VALUES ($1, $2)",
                [followerId, followingId]
            );
            isFollowing = true;
        }

        // Get new followers count
        const countResult = await pool.query(
            "SELECT COUNT(*) FROM followers WHERE following_id = $1",
            [followingId]
        );
        const followersCount = parseInt(countResult.rows[0].count);

        res.json({ success: true, isFollowing, followersCount });
    } catch (error) {
        console.error("Follow error:", error);
        res.status(500).json({ error: "Failed to process follow request" });
    }
});

// GET /api/following - List creators current user follows
app.get("/api/following", authenticateToken, async (req, res) => {
    const userId = req.user.id;
    try {
        const result = await pool.query(`
            SELECT u.id, u.name, cp.profile_image AS avatar_url, u.categories, cp.bio,
                   (SELECT COUNT(*) FROM followers WHERE following_id = u.id) AS followers_count
            FROM followers f
            JOIN users u ON f.following_id = u.id
            LEFT JOIN creators_page cp ON u.id = cp.user_id
            WHERE f.follower_id = $1
            ORDER BY f.created_at DESC
        `, [userId]);
        res.json(result.rows);
    } catch (error) {
        console.error("Fetch following error:", error);
        res.status(500).json({ error: "Failed to fetch following" });
    }
});

// GET /api/following/posts - Feed from followed creators
app.get("/api/following/posts", authenticateToken, async (req, res) => {
    const userId = req.user.id;
    const { limit = 20, offset = 0 } = req.query;

    try {
        const parsedLimit = parseInt(limit);
        const parsedOffset = parseInt(offset);

        const result = await pool.query(`
            SELECT 
                p.id, p.type, p.title, p.caption, array_to_json(p.tags) AS tags,
                p.images, p.video_url, p.audio_url, p.created_at, p.views,
                p.duration, p.read_time, p.is_premium, p.visibility,
                p.is_copost, p.cohost_host_id,
                u.name AS creator_name, u.username AS creator_username, cp.profile_image AS creator_avatar,
                hu.name AS host_name, hu.username AS host_username, hcp.profile_image AS host_avatar,
                u.badge_level AS creator_badge_level,
                COUNT(DISTINCT l.id) AS likes, COUNT(DISTINCT c.id) AS comments,
                EXISTS(SELECT 1 FROM likes WHERE user_id = $1 AND post_id = p.id) AS is_liked,
                EXISTS(SELECT 1 FROM bookmarks WHERE user_id = $1 AND post_id = p.id) AS is_bookmarked
            FROM posts p
            JOIN followers f ON (p.user_id = f.following_id OR p.cohost_host_id = f.following_id)
            JOIN users u ON p.user_id = u.id
            LEFT JOIN creators_page cp ON p.user_id = cp.user_id
            LEFT JOIN users hu ON p.cohost_host_id = hu.id
            LEFT JOIN creators_page hcp ON p.cohost_host_id = hcp.user_id
            LEFT JOIN likes l ON p.id = l.post_id
            LEFT JOIN comments c ON p.id = c.post_id
            WHERE f.follower_id = $1
              AND p.is_draft = FALSE
              AND p.status = 'approved'
              AND p.expires_at > NOW()
              AND p.visibility IN ('public', 'followers')
              AND p.is_premium = FALSE
            GROUP BY p.id, u.name, u.username, cp.profile_image, hu.name, hu.username, hcp.profile_image, u.badge_level
            ORDER BY p.created_at DESC
            LIMIT $2 OFFSET $3
        `, [userId, parsedLimit, parsedOffset]);

        const posts = result.rows.map(post => ({
            id: post.id,
            type: post.type,
            title: post.title,
            caption: post.caption,
            tags: post.tags,
            images: post.images,
            video_url: post.video_url,
            audio_url: post.audio_url,
            created_at: post.created_at,
            views: post.views,
            duration: post.duration,
            read_time: post.read_time,
            isPremium: post.is_premium,
            visibility: post.visibility,
            creatorName: post.creator_name,
            creatorUsername: post.creator_username || null,
            creatorAvatar: post.creator_avatar || "https://placehold.co/40x40",
            creatorBadgeLevel: post.creator_badge_level || 0,
            likes: parseInt(post.likes) || 0,
            comments: parseInt(post.comments) || 0,
            isLiked: post.is_liked,
            isBookmarked: post.is_bookmarked,
            isCopost: post.is_copost || false,
            cohostHostId: post.cohost_host_id || null,
            hostName: post.host_name || null,
            hostUsername: post.host_username || null,
            hostAvatar: post.host_avatar || null
        }));

        res.json({ posts });
    } catch (error) {
        console.error("Fetch following posts error:", error);
        res.status(500).json({ error: "Failed to fetch following posts" });
    }
});

// GET /api/creators/:creatorId/followers - Who follows this creator
app.get("/api/creators/:creatorId/followers", authenticateToken, async (req, res) => {
    const creatorId = parseInt(req.params.creatorId);
    const currentUserId = req.user.id;
    try {
        const result = await pool.query(`
            SELECT u.id, u.name, cp.profile_image AS avatar_url, cp.bio,
                   EXISTS(SELECT 1 FROM followers WHERE follower_id = $2 AND following_id = u.id) AS is_following
            FROM followers f
            JOIN users u ON f.follower_id = u.id
            LEFT JOIN creators_page cp ON u.id = cp.user_id
            WHERE f.following_id = $1
            ORDER BY f.created_at DESC
        `, [creatorId, currentUserId]);
        res.json(result.rows);
    } catch (error) {
        console.error("Fetch creator followers error:", error);
        res.status(500).json({ error: "Failed to fetch followers" });
    }
});

// GET /api/creators/:creatorId/following - Who this creator follows
app.get("/api/creators/:creatorId/following", authenticateToken, async (req, res) => {
    const creatorId = parseInt(req.params.creatorId);
    const currentUserId = req.user.id;
    try {
        const result = await pool.query(`
            SELECT u.id, u.name, cp.profile_image AS avatar_url, cp.bio,
                   EXISTS(SELECT 1 FROM followers WHERE follower_id = $2 AND following_id = u.id) AS is_following
            FROM followers f
            JOIN users u ON f.following_id = u.id
            LEFT JOIN creators_page cp ON u.id = cp.user_id
            WHERE f.follower_id = $1
            ORDER BY f.created_at DESC
        `, [creatorId, currentUserId]);
        res.json(result.rows);
    } catch (error) {
        console.error("Fetch creator following error:", error);
        res.status(500).json({ error: "Failed to fetch following" });
    }
});

// GET /api/creators/:creatorId/follow-status - Check follow state + mutual
app.get("/api/creators/:creatorId/follow-status", authenticateToken, async (req, res) => {
    const followerId = req.user.id;
    const followingId = parseInt(req.params.creatorId);

    try {
        const checkResult = await pool.query(
            "SELECT id FROM followers WHERE follower_id = $1 AND following_id = $2",
            [followerId, followingId]
        );

        const checkReverse = await pool.query(
            "SELECT id FROM followers WHERE follower_id = $1 AND following_id = $2",
            [followingId, followerId]
        );

        const countResult = await pool.query(
            "SELECT COUNT(*) FROM followers WHERE following_id = $1",
            [followingId]
        );

        res.json({
            isFollowing: checkResult.rowCount > 0,
            isFollowedBy: checkReverse.rowCount > 0,
            followersCount: parseInt(countResult.rows[0].count)
        });
    } catch (error) {
        console.error("Follow status check error:", error);
        res.status(500).json({ error: "Failed to check follow status" });
    }
});

// GET /api/suggested-creators - Suggested creators logic
app.get("/api/suggested-creators", authenticateToken, async (req, res) => {
    const userId = req.user.id;
    try {
        // Query to find creators who follow the user, but the user doesn't follow back
        const followsUserNotFollowedBack = await pool.query(`
            SELECT u.id, u.name, cp.profile_image AS avatar_url, cp.bio, 'follows_you' as reason,
                   (SELECT COUNT(*) FROM followers WHERE following_id = u.id) AS followers_count
            FROM followers f
            JOIN users u ON f.follower_id = u.id
            LEFT JOIN creators_page cp ON u.id = cp.user_id
            WHERE f.following_id = $1 
            AND NOT EXISTS (
                SELECT 1 FROM followers WHERE follower_id = $1 AND following_id = u.id
            )
            LIMIT 10
        `, [userId]);

        let suggested = followsUserNotFollowedBack.rows;

        // If not enough, get top creators not already followed
        if (suggested.length < 10) {
            const topCreators = await pool.query(`
                SELECT u.id, u.name, cp.profile_image AS avatar_url, cp.bio, 'popular' as reason,
                       (SELECT COUNT(*) FROM followers WHERE following_id = u.id) AS followers_count
                FROM users u
                LEFT JOIN creators_page cp ON u.id = cp.user_id
                WHERE u.is_creator = true 
                  AND u.id != $1
                  AND NOT EXISTS (
                      SELECT 1 FROM followers WHERE follower_id = $1 AND following_id = u.id
                  )
                  AND u.id NOT IN (
                      SELECT follower_id FROM followers WHERE following_id = $1
                  )
                ORDER BY followers_count DESC
                LIMIT $2
            `, [userId, 10 - suggested.length]);
            
            suggested = suggested.concat(topCreators.rows);
        }

        res.json(suggested);
    } catch (error) {
        console.error("Fetch suggested creators error:", error);
        res.status(500).json({ error: "Failed to fetch suggested creators" });
    }
});

// REST Endpoints (for history and starting convos; authenticate with your middleware)

// GET /conversations - Fetch user's conversations with previews
app.get('/conversations', authenticateToken, async (req, res) => {
    const userId = req.user.id;
    try {
        const result = await pool.query(`
            SELECT 
                c.id, 
                CASE WHEN c.user1_id = $1 THEN u2.name ELSE u1.name END AS recipient_name,
                CASE WHEN c.user1_id = $1 THEN u2.id ELSE u1.id END AS recipient_id,
                m.content AS last_message,
                m.created_at AS last_message_at
            FROM conversations c
            LEFT JOIN users u1 ON c.user1_id = u1.id
            LEFT JOIN users u2 ON c.user2_id = u2.id
            LEFT JOIN LATERAL (
                SELECT content, created_at FROM messages 
                WHERE conversation_id = c.id ORDER BY created_at DESC LIMIT 1
            ) m ON true
            WHERE c.user1_id = $1 OR c.user2_id = $1
            ORDER BY COALESCE(m.created_at, c.created_at) DESC
        `, [userId]);
        res.json(result.rows);
    } catch (error) {
        console.error('Fetch conversations error:', error);
        res.status(500).json({ error: 'Failed to fetch conversations' });
    }
});

// GET /conversations/:id/messages - Paginated history
app.get('/conversations/:id/messages', authenticateToken, async (req, res) => {
    const { id } = req.params;
    const userId = req.user.id;
    const { limit = 50, offset = 0 } = req.query;
    try {
        // Validate access
        const accessCheck = await pool.query(
            `SELECT id FROM conversations WHERE id = $1 AND (user1_id = $2 OR user2_id = $2)`,
            [id, userId]
        );
        if (accessCheck.rowCount === 0) return res.status(403).json({ error: 'Unauthorized' });

        const result = await pool.query(`
            SELECT m.*, u.name AS sender_name 
            FROM messages m
            JOIN users u ON m.sender_id = u.id
            WHERE m.conversation_id = $1
            ORDER BY m.created_at DESC
            LIMIT $2 OFFSET $3
        `, [id, limit, offset]);
        res.json(result.rows);
    } catch (error) {
        console.error('Fetch messages error:', error);
        res.status(500).json({ error: 'Failed to fetch messages' });
    }
});

// POST /conversations - Start new conversation (if not exists)
app.post('/conversations', authenticateToken, async (req, res) => {
    const userId = req.user.id;
    const { recipientId } = req.body;
    if (userId === recipientId) return res.status(400).json({ error: 'Cannot message yourself' });
        // In POST /conversations
try {
    const [user1, user2] = [userId, recipientId].sort((a, b) => a - b);
    const insertResult = await pool.query(`
        INSERT INTO conversations (user1_id, user2_id)
        VALUES ($1, $2)
        ON CONFLICT (user1_id, user2_id) DO NOTHING
        RETURNING id
    `, [user1, user2]);

    let conversationId;
    if (insertResult.rowCount > 0) {
        conversationId = insertResult.rows[0].id;
    } else {
        const selectResult = await pool.query(`
            SELECT id FROM conversations WHERE user1_id = $1 AND user2_id = $2
        `, [user1, user2]);
        if (selectResult.rowCount === 0) throw new Error('Conversation not found after insert attempt');
        conversationId = selectResult.rows[0].id;
    }
    res.json({ conversationId });
} catch (error) {
    console.error('Start conversation error:', error);
    res.status(500).json({ error: 'Failed to start conversation' });
}
});
