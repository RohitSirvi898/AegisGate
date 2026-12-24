import mongoose, { Document, Schema } from 'mongoose';

export interface IThreatLog extends Document {
  eventId?: string;
  contentFingerprint?: string;
  schemaVersion?: number;
  requestId?: string;
  replayGeneration?: number;
  projectId: string | null;
  clientIp: string;
  endpoint: string;
  method: string;
  timestamp: Date;
  rawBody?: string;
  category?: string;
  attackVector: string;
  severity: string;
  summary: string;
  createdAt: Date;
}

const ThreatLogSchema = new Schema(
  {
    eventId: { type: String, required: false },
    contentFingerprint: { type: String, required: false },
    schemaVersion: { type: Number, required: false },
    requestId: { type: String, required: false },
    replayGeneration: { type: Number, required: false },
    projectId: { type: String, required: false, default: null, index: true },
    clientIp: { type: String, required: true },
    endpoint: { type: String, required: true },
    method: { type: String, required: true },
    timestamp: { type: Date, required: true },
    rawBody: { type: String, required: false },
    category: { type: String, required: false },
    attackVector: { type: String, required: true },
    severity: { type: String, required: true },
    summary: { type: String, required: true },
    createdAt: { type: Date, default: Date.now }
  },
  {
    collection: 'threat_logs',
    versionKey: false
  }
);

ThreatLogSchema.index(
  { projectId: 1, eventId: 1 },
  {
    unique: true,
    partialFilterExpression: { eventId: { $type: 'string' } },
    name: 'uniq_threat_project_event_v2'
  }
);
ThreatLogSchema.index(
  { projectId: 1, createdAt: -1, _id: -1 },
  { name: 'idx_threat_project_created_id' }
);

export const ThreatLogModel = mongoose.model<IThreatLog>('ThreatLog', ThreatLogSchema, 'threat_logs');
