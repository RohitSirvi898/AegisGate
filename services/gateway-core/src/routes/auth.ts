import bcrypt from 'bcryptjs';
import { Router, type Request, type Response } from 'express';

import { normalizeUserRole, UserModel } from '../models/User.js';
import { signControlPlaneToken } from '../utils/jwt.js';

const authRouter = Router();

const MAX_EMAIL_LENGTH = 254;
const EMAIL_FORMAT_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const MIN_REGISTER_PASSWORD_CHARS = 12;
const MAX_PASSWORD_UTF8_BYTES = 72;

// Precomputed valid bcrypt hash (cost 10) for uniform timing when an account does not exist.
const DUMMY_BCRYPT_HASH = '$2b$10$CwTycUXWue0Thq9StjUM0uJ8l1M5K2Z2f1s9xP4wQ6rT8vN0yB2C6';

authRouter.post('/register', async (req: Request, res: Response) => {
  try {
    const { email, password } = req.body ?? {};
    if (!email || !password || typeof email !== 'string' || typeof password !== 'string') {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Email and password are required and must be valid strings.'
      });
    }

    const trimmedEmail = email.trim().toLowerCase();
    if (!trimmedEmail || trimmedEmail.length > MAX_EMAIL_LENGTH || !EMAIL_FORMAT_REGEX.test(trimmedEmail)) {
      return res.status(400).json({
        error: 'Bad Request',
        message: `Email must be a valid address up to ${MAX_EMAIL_LENGTH} characters.`
      });
    }

    if (password.length < MIN_REGISTER_PASSWORD_CHARS) {
      return res.status(400).json({
        error: 'Bad Request',
        message: `Password must be at least ${MIN_REGISTER_PASSWORD_CHARS} characters long.`
      });
    }

    if (Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_UTF8_BYTES) {
      return res.status(400).json({
        error: 'Bad Request',
        message: `Password must not exceed ${MAX_PASSWORD_UTF8_BYTES} UTF-8 bytes.`
      });
    }

    const existingUser = await UserModel.findOne({ email: trimmedEmail });
    if (existingUser) {
      return res.status(409).json({
        error: 'Conflict',
        message: 'A user with this email address already exists.'
      });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    // Public registration always creates a tenant; any caller-supplied role is ignored.
    const newUser = new UserModel({
      email: trimmedEmail,
      password: hashedPassword,
      role: 'tenant'
    });

    await newUser.save();

    const userId = String(newUser._id);
    const token = signControlPlaneToken(userId);
    const role = normalizeUserRole(newUser.role);

    res.setHeader('Authorization', `Bearer ${token}`);
    res.setHeader('x-auth-token', token);
    res.setHeader('Access-Control-Expose-Headers', 'Authorization, x-auth-token');

    return res.status(201)
      .cookie('x-auth-token', token, {
        maxAge: 1000 * 60 * 60 * 24,
        httpOnly: true,
        secure: true,
        sameSite: 'strict'
      })
      .json({
        success: true,
        message: 'User registered successfully.',
        token,
        user: {
          id: userId,
          email: newUser.email,
          role
        }
      });
  } catch (err: any) {
    if (err?.code === 11000) {
      return res.status(409).json({
        error: 'Conflict',
        message: 'A user with this email address already exists.'
      });
    }
    console.error('❌ Registration Failure:', err?.name || 'Error');
    return res.status(503).json({
      error: 'auth_backend_unavailable',
      message: 'Failed to register new user.'
    });
  }
});

authRouter.post('/login', async (req: Request, res: Response) => {
  try {
    const { email, password } = req.body ?? {};
    if (!email || !password || typeof email !== 'string' || typeof password !== 'string') {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Email and password are required and must be valid strings.'
      });
    }

    const trimmedEmail = email.trim().toLowerCase();
    if (!trimmedEmail || trimmedEmail.length > MAX_EMAIL_LENGTH) {
      return res.status(400).json({
        error: 'Bad Request',
        message: `Email must be a valid address up to ${MAX_EMAIL_LENGTH} characters.`
      });
    }

    if (Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_UTF8_BYTES) {
      return res.status(400).json({
        error: 'Bad Request',
        message: `Password must not exceed ${MAX_PASSWORD_UTF8_BYTES} UTF-8 bytes.`
      });
    }

    const user = await UserModel.findOne({ email: trimmedEmail });
    if (!user || !user.password) {
      await bcrypt.compare(password, DUMMY_BCRYPT_HASH);
      return res.status(401).json({
        error: 'Unauthorized',
        message: 'Invalid email or password.'
      });
    }

    const isPasswordMatch = await bcrypt.compare(password, user.password);
    if (!isPasswordMatch) {
      return res.status(401).json({
        error: 'Unauthorized',
        message: 'Invalid email or password.'
      });
    }

    const userId = String(user._id);
    const token = signControlPlaneToken(userId);
    const role = normalizeUserRole(user.role);

    res.setHeader('Authorization', `Bearer ${token}`);
    res.setHeader('x-auth-token', token);
    res.setHeader('Access-Control-Expose-Headers', 'Authorization, x-auth-token');

    return res.status(200)
      .cookie('x-auth-token', token, {
        maxAge: 1000 * 60 * 60 * 24,
        httpOnly: true,
        secure: true,
        sameSite: 'strict'
      })
      .json({
        success: true,
        message: 'User logged in successfully.',
        token,
        user: {
          id: userId,
          email: user.email,
          role
        }
      });
  } catch (err: any) {
    console.error('❌ Login Failure:', err?.name || 'Error');
    return res.status(503).json({
      error: 'auth_backend_unavailable',
      message: 'Failed to authenticate user.'
    });
  }
});

export { authRouter };
