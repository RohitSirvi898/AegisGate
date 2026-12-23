import mongoose, { Document, Schema } from 'mongoose';

export interface IAuditLog extends Document {
  eventId?: string;
  contentFingerprint?: string;
  schemaVersion?: number;
  kind?: string;
  replayGeneration?: number;
  requestId: string;
  projectId: string | null;
  apiKeyId?: string;
  ip: string;
  method: string;
  path: string;
  rule?: string;
  errorCode?: string;
  severity?: string;
  summary?: string;
  status: number;
  upstreamOrigin?: string;
  headers?: Map<string, string>;
  body?: any;
  reportedClientIp?: string;
  reportedTimestamp?: Date;
  createdAt: Date;
}

const AuditLogSchema: Schema = new Schema(
  {
    eventId: { type: String, required: false },
    contentFingerprint: { type: String, required: false },
    schemaVersion: { type: Number, required: false },
    kind: { type: String, required: false },
    replayGeneration: { type: Number, required: false },
    requestId: { type: String, required: true, index: true },
    projectId: { type: String, required: false, default: null, index: true },
    apiKeyId: { type: String, required: false },
    ip: { type: String, required: true },
    method: { type: String, required: true },
    path: { type: String, required: true },
    rule: { type: String, required: false },
    errorCode: { type: String, required: false },
    severity: { type: String, required: false },
    summary: { type: String, required: false },
    status: { type: Number, required: true },
    upstreamOrigin: { type: String, required: false },
    headers: { type: Map, of: String, required: false },
    body: { type: Schema.Types.Mixed, required: false },
    reportedClientIp: { type: String, required: false },
    reportedTimestamp: { type: Date, required: false },
    createdAt: { type: Date, default: Date.now }
  },
  {
    collection: 'audit_logs',
    versionKey: false
  }
);

AuditLogSchema.index({ createdAt: 1 }, { expireAfterSeconds: 30 * 24 * 60 * 60 });
AuditLogSchema.index({ projectId: 1, createdAt: -1 });
AuditLogSchema.index(
  { projectId: 1, eventId: 1 },
  {
    unique: true,
    partialFilterExpression: { eventId: { $type: 'string' } },
    name: 'uniq_audit_project_event_v2'
  }
);

export const AuditLogModel = mongoose.model<IAuditLog>('AuditLog', AuditLogSchema, 'audit_logs');
export { AuditLogModel as AuditLog };
