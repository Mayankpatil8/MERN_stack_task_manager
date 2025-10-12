import asyncHandler from "express-async-handler";
import jwt from "jsonwebtoken";
import User from "../models/auth/UserModel.js";

// Protect routes (user must be logged in)
export const protect = asyncHandler(async (req, res, next) => {
  try {
    // check if token exists in cookies
    const token = req.cookies.token;

    if (!token) {
      // stop execution and return 401
      return res.status(401).json({ message: "Not authorized, please login!" });
    }

    // verify the token
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    // get user details from DB excluding password
    const user = await User.findById(decoded.id).select("-password");

    if (!user) {
      return res.status(404).json({ message: "User not found!" });
    }

    // attach user to request object
    req.user = user;

    // continue to next middleware/controller
    next();
  } catch (error) {
    // token verification failed
    return res.status(401).json({ message: "Not authorized, token failed!" });
  }
});

// Admin-only middleware
export const adminMiddleware = asyncHandler(async (req, res, next) => {
  if (req.user && req.user.role === "admin") {
    return next(); // proceed if admin
  }
  return res.status(403).json({ message: "Only admins can do this!" });
});

// Creator (or admin) middleware
export const creatorMiddleware = asyncHandler(async (req, res, next) => {
  if (req.user && (req.user.role === "creator" || req.user.role === "admin")) {
    return next(); // proceed if creator or admin
  }
  return res.status(403).json({ message: "Only creators can do this!" });
});

// Verified user middleware
export const verifiedMiddleware = asyncHandler(async (req, res, next) => {
  if (req.user && req.user.isVerified) {
    return next(); // proceed if verified
  }
  return res.status(403).json({ message: "Please verify your email address!" });
});
