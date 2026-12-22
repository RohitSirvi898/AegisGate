import bcrypt from 'bcryptjs';
import { Router, type Request, type Response } from 'express';

import { normalizeUserRole, UserModel } from '../models/User.js';
import { signControlPlaneToken } from '../utils/jwt.js';

const authRouter = Router();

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
    if (!trimmedEmail || !password.length) {
      return res.status(400).json({
        error: 'Bad Request',
        message: 'Email and password must not be empty.'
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
    console.error('❌ Registration Failure:', err?.message || err);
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

    const user = await UserModel.findOne({ email: trimmedEmail });
    if (!user || !user.password) {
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
    console.error('❌ Login Failure:', err?.message || err);
    return res.status(503).json({
      error: 'auth_backend_unavailable',
      message: 'Failed to authenticate user.'
    });
  }
});

export { authRouter };
