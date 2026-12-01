import dotenv from "dotenv";
dotenv.config();

import express from "express";
import mongoose from "mongoose";
import cors from "cors";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import bcrypt from "bcryptjs";

import authRoutes from "./src/routes/authRoutes.js";
import productRoutes from "./src/routes/productRoutes.js";
import systemRoutes from "./src/routes/systemRoutes.js";
import projectRoutes from "./src/routes/projectRoutes.js";
import User from "./src/models/User.js";
import reviewRoutes from "./src/routes/reviewRoutes.js";
import newArrivalRoutes from "./src/routes/newArrivalRoutes.js";

const app = express();

// ===============================
// SECURITY
// ===============================

app.use(helmet());

const allowedOrigins = (
  process.env.CLIENT_URL || "http://localhost:5173"
)
  .split(",")
  .map((value) => value.trim())
  .filter(Boolean);

app.use(
  cors({
    origin: (origin, callback) => {
      // Allow requests without an origin (health checks, server tools).
      if (!origin) {
        return callback(null, true);
      }

      if (allowedOrigins.includes("*") || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }

      console.error("CORS blocked origin:", origin);

      return callback(
        new Error("This website origin is not allowed by API CORS settings.")
      );
    },
  })
);

// ===============================
// MIDDLEWARE
// ===============================

app.use(express.json({ limit: "1mb" }));

// ===============================
// HEALTH CHECK
// ===============================

app.get("/api/health", (_req, res) => {
  res.status(200).json({
    status: "ok",
    app: "HAIL MARY Solar API",
    database: mongoose.connection.readyState === 1
      ? "connected"
      : "disconnected",
  });
});

// ===============================
// RATE LIMITING
// ===============================

app.use(
  "/api/auth",
  rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 100,
    skip: () => process.env.NODE_ENV !== "production",
  })
);

// ===============================
// API ROUTES
// ===============================

app.use("/api/auth", authRoutes);

app.use("/api/products", productRoutes);

app.use("/api/systems", systemRoutes);

app.use("/api/projects", projectRoutes);

app.use("/api/reviews", reviewRoutes);

app.use("/api/new-arrival", newArrivalRoutes);

// ===============================
// 404 HANDLER
// ===============================

app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: `Route not found: ${req.method} ${req.originalUrl}`,
  });
});

// ===============================
// ERROR HANDLER
// ===============================

app.use((err, req, res, next) => {
  console.error("API Error:", err.message);

  if (res.headersSent) {
    return next(err);
  }

  res.status(err.status || 500).json({
    success: false,
    message: err.message || "Internal server error",
  });
});

// ===============================
// SERVER CONFIGURATION
// ===============================

const PORT = process.env.PORT || 5000;

// ===============================
// START SERVER
// ===============================

async function start() {
  try {
    // Check required environment variables.

    if (!process.env.MONGO_URI || !process.env.JWT_SECRET) {
      throw new Error(
        "MONGO_URI and JWT_SECRET must be configured."
      );
    }

    // Connect MongoDB.

    await mongoose.connect(process.env.MONGO_URI);

    console.log("MongoDB connected successfully");

    // Admin configuration.

    const email = process.env.ADMIN_EMAIL?.toLowerCase().trim();
    const password = process.env.ADMIN_PASSWORD;

    if (!email || !password || password.length < 12) {
      throw new Error(
        "Set ADMIN_EMAIL and ADMIN_PASSWORD (minimum 12 characters)."
      );
    }

    // Check existing admin.

    const existingWithEmail = await User.findOne({ email });

    if (existingWithEmail && existingWithEmail.role !== "admin") {
      throw new Error(
        `The configured admin email ${email} is already registered as a customer.`
      );
    }

    // Hash admin password.

    const passwordHash = await bcrypt.hash(password, 12);

    await User.findOneAndUpdate(
      { email, role: "admin" },
      {
        $set: {
          name: process.env.ADMIN_NAME || "Administrator",
          email,
          passwordHash,
          role: "admin",
        },
      },
      {
        upsert: true,
        new: true,
        setDefaultsOnInsert: true,
      }
    );

    console.log(`Administrator credentials ready: ${email}`);

    // Start server.

    app.listen(PORT, "0.0.0.0", () => {
      console.log(`HAIL MARY API running on port ${PORT}`);
      console.log(`Environment: ${process.env.NODE_ENV || "development"}`);
    });

  } catch (error) {
    console.error("Startup failed:", error.message);
    process.exit(1);
  }
}

start();