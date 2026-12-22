import mongoose, { Document, Schema } from 'mongoose';

export type UserRole = 'tenant' | 'operator';

export interface IUser extends Document {
  email: string;
  password?: string;
  role: UserRole;
  createdAt: Date;
}

const UserSchema = new Schema({
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  password: { type: String, required: true },
  role: {
    type: String,
    enum: ['tenant', 'operator'],
    default: 'tenant',
    required: true
  },
  createdAt: { type: Date, default: Date.now }
});

export function normalizeUserRole(rawRole: unknown): UserRole {
  return rawRole === 'operator' ? 'operator' : 'tenant';
}

export const UserModel = mongoose.model<IUser>('User', UserSchema, 'users');
