const express = require('express');
const http = require('http');
const socketIo = require('socket.io');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const compression = require('compression');
const { v4: uuidv4, v5: uuidv5 } = require('uuid');
const Redis = require('redis');
const mongoose = require('mongoose');
const fs = require('fs').promises;
const path = require('path');
const crypto = require('crypto');


const app = express();
const server = http.createServer(app);


const io = socketIo(server, {
  cors: {
    origin: "*",
    methods: ["GET", "POST", "PUT", "DELETE"],
    credentials: true
  },
  pingTimeout: 60000,
  pingInterval: 25000,
  upgradeTimeout: 30000,
  maxHttpBufferSize: 1e8, // 100MB
  allowEIO3: true,
  transports: ['websocket', 'polling']
});


const redisClient = Redis.createClient({
  host: process.env.REDIS_HOST || 'localhost',
  port: process.env.REDIS_PORT || 6379,
  password: "Redis123" || undefined,
  retryDelayOnFailover: 100,
  enableReadyCheck: false,
  maxRetriesPerRequest: null
});


mongoose.connect("mongodb+srv://OutSources:Password@cluster0.2son9.mongodb.net/Workspace?retryWrites=true&w=majority&appName=Cluster0" , {
 useNewUrlParser: true,
      useUnifiedTopology: true,
      maxPoolSize: 10,
      serverSelectionTimeoutMS: 5000,
      socketTimeoutMS: 45000,
      retryWrites: true,
      retryReads: true
});


app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      scriptSrc: ["'self'"],
      connectSrc: ["'self'", "ws:", "wss:"]
    }
  }
}));

app.use(compression({
  filter: (req, res) => {
    if (req.headers['x-no-compression']) return false;
    return compression.filter(req, res);
  },
  level: 6,
  threshold: 1024
}));

app.use(cors({
  origin:"*",
  credentials: true,
  optionsSuccessStatus: 200
}));

app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));


const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 1000, 
  message: 'Too many requests from this IP, please try again later.',
  standardHeaders: true,
  legacyHeaders: false,
  handler: (req, res) => {
    res.status(429).json({
      error: 'Rate limit exceeded',
      retryAfter: Math.round(req.rateLimit.resetTime / 1000)
    });
  }
});

app.use('/api/', limiter);

// Unique Application Identifier
const APPLICATION_ID = 'COLLAB_WS_' + crypto.randomBytes(16).toString('hex').toUpperCase();
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(64).toString('hex');
const ENCRYPTION_KEY = crypto.randomBytes(32);

console.log(`🚀 Application ID: ${APPLICATION_ID}`);

// Advanced Data Models
const UserSchema = new mongoose.Schema({
  userId: { type: String, unique: true, required: true },
  username: { type: String, required: true, trim: true, minlength: 3, maxlength: 30 },
  email: { type: String, required: true, unique: true, lowercase: true },
  passwordHash: { type: String, required: true },
  avatar: { type: String, default: null },
  status: { type: String, enum: ['online', 'away', 'busy', 'offline'], default: 'offline' },
  lastSeen: { type: Date, default: Date.now },
  preferences: {
    theme: { type: String, enum: ['light', 'dark', 'auto'], default: 'auto' },
    notifications: { type: Boolean, default: true },
    language: { type: String, default: 'en' }
  },
  permissions: [{
    workspace: String,
    role: { type: String, enum: ['owner', 'admin', 'editor', 'viewer'] }
  }],
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now }
});

const WorkspaceSchema = new mongoose.Schema({
  workspaceId: { type: String, unique: true, required: true },
  name: { type: String, required: true, trim: true },
  description: { type: String, maxlength: 500 },
  owner: { type: String, required: true },
  members: [{
    userId: String,
    role: { type: String, enum: ['owner', 'admin', 'editor', 'viewer'] },
    joinedAt: { type: Date, default: Date.now }
  }],
  settings: {
    isPublic: { type: Boolean, default: false },
    allowGuests: { type: Boolean, default: false },
    maxMembers: { type: Number, default: 100 }
  },
  documents: [{ type: String }], // Document IDs
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now }
});

const DocumentSchema = new mongoose.Schema({
  documentId: { type: String, unique: true, required: true },
  workspaceId: { type: String, required: true },
  title: { type: String, required: true },
  content: { type: Object, default: {} }, // Rich text content
  type: { type: String, enum: ['document', 'whiteboard', 'spreadsheet'], default: 'document' },
  version: { type: Number, default: 1 },
  collaborators: [{
    userId: String,
    cursor: { line: Number, column: Number },
    selection: { start: Object, end: Object },
    lastActivity: { type: Date, default: Date.now }
  }],
  changeHistory: [{
    userId: String,
    operation: Object,
    timestamp: { type: Date, default: Date.now },
    version: Number
  }],
  permissions: {
    read: [String],
    write: [String],
    admin: [String]
  },
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now }
});

const SessionSchema = new mongoose.Schema({
  sessionId: { type: String, unique: true, required: true },
  userId: { type: String, required: true },
  workspaceId: String,
  socketId: String,
  ipAddress: String,
  userAgent: String,
  location: {
    country: String,
    city: String,
    timezone: String
  },
  isActive: { type: Boolean, default: true },
  lastPing: { type: Date, default: Date.now },
  createdAt: { type: Date, default: Date.now },
  expiresAt: { type: Date, default: Date.now, expires: 86400 } // 24 hours
});

const User = mongoose.model('User', UserSchema);
const Workspace = mongoose.model('Workspace', WorkspaceSchema);
const Document = mongoose.model('Document', DocumentSchema);
const Session = mongoose.model('Session', SessionSchema);

// Advanced Utility Classes
class EncryptionManager {
  static encrypt(text) {
    const cipher = crypto.createCipher('aes-256-cbc', ENCRYPTION_KEY);
    let encrypted = cipher.update(text, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    return encrypted;
  }

  static decrypt(encryptedText) {
    const decipher = crypto.createDecipher('aes-256-cbc', ENCRYPTION_KEY);
    let decrypted = decipher.update(encryptedText, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    return decrypted;
  }
}

class SessionManager {
  static async createSession(userId, socketId, metadata = {}) {
    const sessionId = uuidv4();
    const session = new Session({
      sessionId,
      userId,
      socketId,
      ipAddress: metadata.ipAddress,
      userAgent: metadata.userAgent,
      location: metadata.location
    });
    
    await session.save();
    await redisClient.setex(`session:${sessionId}`, 86400, JSON.stringify(session));
    return sessionId;
  }

  static async getSession(sessionId) {
    try {
      const cached = await redisClient.get(`session:${sessionId}`);
      if (cached) return JSON.parse(cached);
      
      const session = await Session.findOne({ sessionId, isActive: true });
      if (session) {
        await redisClient.setex(`session:${sessionId}`, 3600, JSON.stringify(session));
      }
      return session;
    } catch (error) {
      console.error('Session retrieval error:', error);
      return null;
    }
  }

  static async destroySession(sessionId) {
    await Session.updateOne({ sessionId }, { isActive: false });
    await redisClient.del(`session:${sessionId}`);
  }
}

class DocumentOperationalTransform {
  static applyOperation(document, operation) {
    const { type, position, content, userId, timestamp } = operation;
    
    switch (type) {
      case 'insert':
        return this.insert(document, position, content, userId, timestamp);
      case 'delete':
        return this.delete(document, position, content.length, userId, timestamp);
      case 'retain':
        return this.retain(document, position, userId, timestamp);
      case 'format':
        return this.format(document, position, content, userId, timestamp);
      default:
        throw new Error(`Unknown operation type: ${type}`);
    }
  }

  static insert(document, position, content, userId, timestamp) {
    const newDocument = { ...document };
    const textContent = newDocument.text || '';
    
    newDocument.text = textContent.slice(0, position) + content + textContent.slice(position);
    newDocument.version = (newDocument.version || 0) + 1;
    newDocument.lastModified = { userId, timestamp };
    
    return newDocument;
  }

  static delete(document, position, length, userId, timestamp) {
    const newDocument = { ...document };
    const textContent = newDocument.text || '';
    
    newDocument.text = textContent.slice(0, position) + textContent.slice(position + length);
    newDocument.version = (newDocument.version || 0) + 1;
    newDocument.lastModified = { userId, timestamp };
    
    return newDocument;
  }

  static retain(document, position, userId, timestamp) {
    // Retain operation - no change to content, just cursor movement
    return { ...document, lastModified: { userId, timestamp } };
  }

  static format(document, position, formatData, userId, timestamp) {
    const newDocument = { ...document };
    if (!newDocument.formatting) newDocument.formatting = [];
    
    newDocument.formatting.push({
      position,
      format: formatData,
      userId,
      timestamp
    });
    
    newDocument.version = (newDocument.version || 0) + 1;
    newDocument.lastModified = { userId, timestamp };
    
    return newDocument;
  }

  static transformOperation(op1, op2) {
    // Simplified operational transform logic
    if (op1.position <= op2.position) {
      if (op1.type === 'insert') {
        op2.position += op1.content.length;
      } else if (op1.type === 'delete') {
        op2.position -= op1.content.length;
      }
    }
    return [op1, op2];
  }
}

class NotificationManager {
  static async sendNotification(userId, notification) {
    const userSocket = await this.getUserSocket(userId);
    if (userSocket) {
      userSocket.emit('notification', {
        id: uuidv4(),
        ...notification,
        timestamp: new Date().toISOString()
      });
    }
    
    // Store notification for offline users
    await redisClient.lpush(`notifications:${userId}`, JSON.stringify({
      id: uuidv4(),
      ...notification,
      timestamp: new Date().toISOString()
    }));
    
    await redisClient.expire(`notifications:${userId}`, 604800); // 7 days
  }

  static async getUserSocket(userId) {
    const sockets = await io.fetchSockets();
    return sockets.find(socket => socket.userId === userId);
  }

  static async getOfflineNotifications(userId) {
    const notifications = await redisClient.lrange(`notifications:${userId}`, 0, -1);
    await redisClient.del(`notifications:${userId}`);
    return notifications.map(n => JSON.parse(n));
  }
}

class AnalyticsManager {
  static async trackEvent(eventType, userId, data = {}) {
    const event = {
      eventType,
      userId,
      data,
      timestamp: new Date().toISOString(),
      applicationId: APPLICATION_ID
    };
    
    await redisClient.lpush('analytics_events', JSON.stringify(event));
    await redisClient.expire('analytics_events', 2592000); // 30 days
  }

  static async getAnalytics(timeRange = '24h') {
    // Implementation for analytics retrieval
    const events = await redisClient.lrange('analytics_events', 0, -1);
    return events.map(e => JSON.parse(e));
  }
}

// Advanced Authentication Middleware
const authenticateSocket = async (socket, next) => {
  try {
    const token = socket.handshake.auth.token || socket.handshake.headers.authorization?.split(' ')[1];
    
    if (!token) {
      return next(new Error('Authentication token required'));
    }

    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await User.findOne({ userId: decoded.userId });
    
    if (!user) {
      return next(new Error('User not found'));
    }

    socket.userId = user.userId;
    socket.user = user;
    next();
  } catch (error) {
    next(new Error('Invalid authentication token'));
  }
};

// Socket.io Connection Handler with Advanced Features
io.use(authenticateSocket);

const connectedUsers = new Map();
const activeRooms = new Map();
const documentStates = new Map();

io.on('connection', async (socket) => {
  try {
    console.log(`🔗 User connected: ${socket.user.username} (${socket.userId})`);
    
    // Create session
    const sessionId = await SessionManager.createSession(socket.userId, socket.id, {
      ipAddress: socket.handshake.address,
      userAgent: socket.handshake.headers['user-agent']
    });
    
    socket.sessionId = sessionId;
    connectedUsers.set(socket.userId, {
      socket,
      user: socket.user,
      sessionId,
      connectedAt: new Date(),
      lastActivity: new Date()
    });

    // Update user status
    await User.updateOne({ userId: socket.userId }, { 
      status: 'online', 
      lastSeen: new Date() 
    });

    // Send offline notifications
    const offlineNotifications = await NotificationManager.getOfflineNotifications(socket.userId);
    if (offlineNotifications.length > 0) {
      socket.emit('offline_notifications', offlineNotifications);
    }

    // Analytics tracking
    await AnalyticsManager.trackEvent('user_connected', socket.userId, {
      sessionId,
      userAgent: socket.handshake.headers['user-agent']
    });

    // Join Workspace
    socket.on('join_workspace', async (data) => {
      try {
        const { workspaceId } = data;
        const workspace = await Workspace.findOne({ workspaceId });
        
        if (!workspace) {
          return socket.emit('error', { message: 'Workspace not found' });
        }

        // Check permissions
        const member = workspace.members.find(m => m.userId === socket.userId);
        if (!member && !workspace.settings.allowGuests) {
          return socket.emit('error', { message: 'Access denied to workspace' });
        }

        socket.join(workspaceId);
        socket.currentWorkspace = workspaceId;

        // Update room tracking
        if (!activeRooms.has(workspaceId)) {
          activeRooms.set(workspaceId, new Set());
        }
        activeRooms.get(workspaceId).add(socket.userId);

        // Notify other users
        socket.to(workspaceId).emit('user_joined_workspace', {
          userId: socket.userId,
          username: socket.user.username,
          avatar: socket.user.avatar,
          timestamp: new Date().toISOString()
        });

        // Send workspace state
        const members = Array.from(activeRooms.get(workspaceId)).map(userId => {
          const user = connectedUsers.get(userId);
          return user ? {
            userId,
            username: user.user.username,
            avatar: user.user.avatar,
            status: user.user.status
          } : null;
        }).filter(Boolean);

        socket.emit('workspace_joined', {
          workspace: {
            id: workspace.workspaceId,
            name: workspace.name,
            description: workspace.description,
            members
          }
        });

        await AnalyticsManager.trackEvent('workspace_joined', socket.userId, { workspaceId });

      } catch (error) {
        console.error('Join workspace error:', error);
        socket.emit('error', { message: 'Failed to join workspace' });
      }
    });

    // Leave Workspace
    socket.on('leave_workspace', async (data) => {
      try {
        const { workspaceId } = data;
        
        socket.leave(workspaceId);
        
        if (activeRooms.has(workspaceId)) {
          activeRooms.get(workspaceId).delete(socket.userId);
        }

        socket.to(workspaceId).emit('user_left_workspace', {
          userId: socket.userId,
          username: socket.user.username,
          timestamp: new Date().toISOString()
        });

        socket.currentWorkspace = null;
        await AnalyticsManager.trackEvent('workspace_left', socket.userId, { workspaceId });

      } catch (error) {
        console.error('Leave workspace error:', error);
      }
    });

    // Document Collaboration
    socket.on('join_document', async (data) => {
      try {
        const { documentId } = data;
        const document = await Document.findOne({ documentId });
        
        if (!document) {
          return socket.emit('error', { message: 'Document not found' });
        }

        // Check read permissions
        if (!document.permissions.read.includes(socket.userId) && 
            !document.permissions.write.includes(socket.userId) &&
            !document.permissions.admin.includes(socket.userId)) {
          return socket.emit('error', { message: 'Access denied to document' });
        }

        socket.join(`document:${documentId}`);
        socket.currentDocument = documentId;

        // Initialize document state if not exists
        if (!documentStates.has(documentId)) {
          documentStates.set(documentId, {
            content: document.content,
            version: document.version,
            collaborators: new Map(),
            operationQueue: []
          });
        }

        const documentState = documentStates.get(documentId);
        documentState.collaborators.set(socket.userId, {
          userId: socket.userId,
          username: socket.user.username,
          avatar: socket.user.avatar,
          cursor: { line: 0, column: 0 },
          selection: null,
          joinedAt: new Date()
        });

        // Send document state
        socket.emit('document_joined', {
          document: {
            id: documentId,
            title: document.title,
            content: documentState.content,
            version: documentState.version,
            type: document.type
          },
          collaborators: Array.from(documentState.collaborators.values())
        });

        // Notify other collaborators
        socket.to(`document:${documentId}`).emit('collaborator_joined', {
          userId: socket.userId,
          username: socket.user.username,
          avatar: socket.user.avatar,
          timestamp: new Date().toISOString()
        });

        await AnalyticsManager.trackEvent('document_joined', socket.userId, { documentId });

      } catch (error) {
        console.error('Join document error:', error);
        socket.emit('error', { message: 'Failed to join document' });
      }
    });

    // Document Operations
    socket.on('document_operation', async (data) => {
      try {
        const { documentId, operation } = data;
        
        if (!socket.currentDocument || socket.currentDocument !== documentId) {
          return socket.emit('error', { message: 'Not joined to document' });
        }

        const document = await Document.findOne({ documentId });
        if (!document.permissions.write.includes(socket.userId) &&
            !document.permissions.admin.includes(socket.userId)) {
          return socket.emit('error', { message: 'Write access denied' });
        }

        const documentState = documentStates.get(documentId);
        if (!documentState) {
          return socket.emit('error', { message: 'Document state not found' });
        }

        // Apply operational transform
        const transformedOperation = {
          ...operation,
          userId: socket.userId,
          timestamp: new Date().toISOString()
        };

        // Apply operation to document state
        documentState.content = DocumentOperationalTransform.applyOperation(
          documentState.content, 
          transformedOperation
        );
        documentState.version += 1;
        documentState.operationQueue.push(transformedOperation);

        // Broadcast to other collaborators
        socket.to(`document:${documentId}`).emit('document_operation', {
          operation: transformedOperation,
          version: documentState.version
        });

        // Acknowledge operation
        socket.emit('operation_acknowledged', {
          operationId: operation.id,
          version: documentState.version
        });

        // Save to database periodically (batch operations)
        if (documentState.operationQueue.length >= 10) {
          await this.saveDocumentState(documentId, documentState);
        }

        await AnalyticsManager.trackEvent('document_operation', socket.userId, {
          documentId,
          operationType: operation.type
        });

      } catch (error) {
        console.error('Document operation error:', error);
        socket.emit('error', { message: 'Operation failed' });
      }
    });

    // Cursor Movement
    socket.on('cursor_move', (data) => {
      try {
        const { documentId, cursor, selection } = data;
        
        if (socket.currentDocument !== documentId) return;

        const documentState = documentStates.get(documentId);
        if (documentState && documentState.collaborators.has(socket.userId)) {
          const collaborator = documentState.collaborators.get(socket.userId);
          collaborator.cursor = cursor;
          collaborator.selection = selection;
          collaborator.lastActivity = new Date();

          socket.to(`document:${documentId}`).emit('collaborator_cursor', {
            userId: socket.userId,
            cursor,
            selection,
            timestamp: new Date().toISOString()
          });
        }
      } catch (error) {
        console.error('Cursor move error:', error);
      }
    });

    // Real-time Chat
    socket.on('send_message', async (data) => {
      try {
        const { workspaceId, message, type = 'text' } = data;
        
        if (!socket.currentWorkspace || socket.currentWorkspace !== workspaceId) {
          return socket.emit('error', { message: 'Not in workspace' });
        }

        const messageData = {
          id: uuidv4(),
          userId: socket.userId,
          username: socket.user.username,
          avatar: socket.user.avatar,
          message,
          type,
          timestamp: new Date().toISOString(),
          workspaceId
        };

        // Broadcast message
        io.to(workspaceId).emit('new_message', messageData);

        // Store in Redis for message history
        await redisClient.lpush(`messages:${workspaceId}`, JSON.stringify(messageData));
        await redisClient.ltrim(`messages:${workspaceId}`, 0, 999); // Keep last 1000 messages
        await redisClient.expire(`messages:${workspaceId}`, 2592000); // 30 days

        await AnalyticsManager.trackEvent('message_sent', socket.userId, { workspaceId, type });

      } catch (error) {
        console.error('Send message error:', error);
        socket.emit('error', { message: 'Failed to send message' });
      }
    });

    // Video Call Signaling
    socket.on('video_call_offer', (data) => {
      const { targetUserId, offer, callId } = data;
      const targetUser = connectedUsers.get(targetUserId);
      
      if (targetUser) {
        targetUser.socket.emit('video_call_offer', {
          callId,
          callerUserId: socket.userId,
          callerUsername: socket.user.username,
          offer
        });
      }
    });

    socket.on('video_call_answer', (data) => {
      const { targetUserId, answer, callId } = data;
      const targetUser = connectedUsers.get(targetUserId);
      
      if (targetUser) {
        targetUser.socket.emit('video_call_answer', {
          callId,
          answer
        });
      }
    });

    socket.on('video_call_ice_candidate', (data) => {
      const { targetUserId, candidate, callId } = data;
      const targetUser = connectedUsers.get(targetUserId);
      
      if (targetUser) {
        targetUser.socket.emit('video_call_ice_candidate', {
          callId,
          candidate
        });
      }
    });

    // Screen Sharing
    socket.on('start_screen_share', (data) => {
      const { workspaceId } = data;
      socket.to(workspaceId).emit('user_started_screen_share', {
        userId: socket.userId,
        username: socket.user.username
      });
    });

    socket.on('stop_screen_share', (data) => {
      const { workspaceId } = data;
      socket.to(workspaceId).emit('user_stopped_screen_share', {
        userId: socket.userId,
        username: socket.user.username
      });
    });

    // File Sharing
    socket.on('share_file', async (data) => {
      try {
        const { workspaceId, fileName, fileSize, fileType, fileData } = data;
        
        if (!socket.currentWorkspace || socket.currentWorkspace !== workspaceId) {
          return socket.emit('error', { message: 'Not in workspace' });
        }

        const fileId = uuidv4();
        const filePath = path.join(__dirname, 'uploads', fileId);
        
        // Save file (in production, use cloud storage)
        await fs.writeFile(filePath, Buffer.from(fileData, 'base64'));

        const fileInfo = {
          id: fileId,
          name: fileName,
          size: fileSize,
          type: fileType,
          uploadedBy: socket.userId,
          uploadedByName: socket.user.username,
          timestamp: new Date().toISOString(),
          path: filePath
        };

        // Broadcast file share
        io.to(workspaceId).emit('file_shared', fileInfo);

        // Store file metadata
        await redisClient.hset(`files:${workspaceId}`, fileId, JSON.stringify(fileInfo));
        await redisClient.expire(`files:${workspaceId}`, 2592000); // 30 days

        await AnalyticsManager.trackEvent('file_shared', socket.userId, {
          workspaceId,
          fileName,
          fileSize,
          fileType
        });

      } catch (error) {
        console.error('File share error:', error);
        socket.emit('error', { message: 'Failed to share file' });
      }
    });

    // Ping/Pong for connection health
    socket.on('ping', () => {
      socket.emit('pong', { timestamp: new Date().toISOString() });
      
      // Update last activity
      const user = connectedUsers.get(socket.userId);
      if (user) {
        user.lastActivity = new Date();
      }
    });

    // Handle disconnection
    socket.on('disconnect', async (reason) => {
      try {
        console.log(`🔌 User disconnected: ${socket.user.username} (${reason})`);
        
        // Update user status
        await User.updateOne({ userId: socket.userId }, { 
          status: 'offline',
          lastSeen: new Date()
        });

        // Clean up from rooms
        if (socket.currentWorkspace) {
          const workspaceId = socket.currentWorkspace;
          
          if (activeRooms.has(workspaceId)) {
            activeRooms.get(workspaceId).delete(socket.userId);
          }

          socket.to(workspaceId).emit('user_left_workspace', {
            userId: socket.userId,
            username: socket.user.username,
            timestamp: new Date().toISOString()
          });
        }

        // Clean up from documents
        if (socket.currentDocument) {
          const documentId = socket.currentDocument;
          const documentState = documentStates.get(documentId);
          
          if (documentState) {
            documentState.collaborators.delete(socket.userId);
            
            socket.to(`document:${documentId}`).emit('collaborator_left', {
              userId: socket.userId,
              username: socket.user.username,
              timestamp: new Date().toISOString()
            });

            // Save document state if there are pending operations
            if (documentState.operationQueue.length > 0) {
              await this.saveDocumentState(documentId, documentState);
            }
          }
        }

        // Destroy session
        if (socket.sessionId) {
          await SessionManager.destroySession(socket.sessionId);
        }

        // Remove from connected users
        connectedUsers.delete(socket.userId);

        await AnalyticsManager.trackEvent('user_disconnected', socket.userId, {
          reason,
          sessionDuration: Date.now() - (connectedUsers.get(socket.userId)?.connectedAt || Date.now())
        });

      } catch (error) {
        console.error('Disconnect handler error:', error);
      }
    });

  
    socket.on('whiteboard_draw', (data) => {
      const { documentId, drawData } = data;
      socket.to(`document:${documentId}`).emit('whiteboard_draw', {
        userId: socket.userId,
        username: socket.user.username,
        drawData,
        timestamp: new Date().toISOString()
      });
    });

   
    socket.on('execute_code', async (data) => {
      try {
        const { documentId, code, language } = data;
        
        // Security check - only allow in code documents
        const document = await Document.findOne({ documentId });
        if (document.type !== 'code') {
          return socket.emit('error', { message: 'Code execution not allowed in this document type' });
        }

        // In production, use sandboxed execution environment
        const executionId = uuidv4();
        
        socket.to(`document:${documentId}`).emit('code_execution_started', {
          userId: socket.userId,
          username: socket.user.username,
          executionId,
          language
        });

        // Simulate code execution (implement actual execution in production)
        setTimeout(() => {
          const result = {
            executionId,
            output: `// Simulated output for ${language}\nconsole.log('Hello World');`,
            error: null,
            executionTime: Math.random() * 1000
          };

          io.to(`document:${documentId}`).emit('code_execution_result', {
            userId: socket.userId,
            username: socket.user.username,
            result
          });
        }, 2000);

      } catch (error) {
        console.error('Code execution error:', error);
        socket.emit('error', { message: 'Code execution failed' });
      }
    });

    // Voice Notes
    socket.on('send_voice_note', async (data) => {
      try {
        const { workspaceId, audioData, duration } = data;
        
        const voiceNoteId = uuidv4();
        const audioBuffer = Buffer.from(audioData, 'base64');
        const audioPath = path.join(__dirname, 'voice_notes', `${voiceNoteId}.webm`);
        
        await fs.writeFile(audioPath, audioBuffer);

        const voiceNote = {
          id: voiceNoteId,
          userId: socket.userId,
          username: socket.user.username,
          avatar: socket.user.avatar,
          duration,
          timestamp: new Date().toISOString(),
          path: audioPath
        };

        io.to(workspaceId).emit('voice_note_received', voiceNote);

        await redisClient.lpush(`voice_notes:${workspaceId}`, JSON.stringify(voiceNote));
        await redisClient.expire(`voice_notes:${workspaceId}`, 2592000);

      } catch (error) {
        console.error('Voice note error:', error);
        socket.emit('error', { message: 'Failed to send voice note' });
      }
    });

    // Polls and Voting
    socket.on('create_poll', async (data) => {
      try {
        const { workspaceId, question, options, anonymous = false } = data;
        
        const pollId = uuidv4();
        const poll = {
          id: pollId,
          question,
          options: options.map((option, index) => ({
            id: index,
            text: option,
            votes: []
          })),
          createdBy: socket.userId,
          createdByName: socket.user.username,
          anonymous,
          active: true,
          createdAt: new Date().toISOString()
        };

        await redisClient.hset(`polls:${workspaceId}`, pollId, JSON.stringify(poll));
        await redisClient.expire(`polls:${workspaceId}`, 604800); // 7 days

        io.to(workspaceId).emit('poll_created', poll);

      } catch (error) {
        console.error('Create poll error:', error);
        socket.emit('error', { message: 'Failed to create poll' });
      }
    });

    socket.on('vote_poll', async (data) => {
      try {
        const { workspaceId, pollId, optionId } = data;
        
        const pollData = await redisClient.hget(`polls:${workspaceId}`, pollId);
        if (!pollData) {
          return socket.emit('error', { message: 'Poll not found' });
        }

        const poll = JSON.parse(pollData);
        
        // Remove previous vote if exists
        poll.options.forEach(option => {
          option.votes = option.votes.filter(vote => vote.userId !== socket.userId);
        });

        // Add new vote
        const option = poll.options.find(opt => opt.id === optionId);
        if (option) {
          option.votes.push({
            userId: socket.userId,
            username: poll.anonymous ? 'Anonymous' : socket.user.username,
            timestamp: new Date().toISOString()
          });
        }

        await redisClient.hset(`polls:${workspaceId}`, pollId, JSON.stringify(poll));

        io.to(workspaceId).emit('poll_updated', poll);

      } catch (error) {
        console.error('Vote poll error:', error);
        socket.emit('error', { message: 'Failed to vote' });
      }
    });

    // Task Management
    socket.on('create_task', async (data) => {
      try {
        const { workspaceId, title, description, assignedTo, priority = 'medium', dueDate } = data;
        
        const taskId = uuidv4();
        const task = {
          id: taskId,
          title,
          description,
          assignedTo,
          assignedBy: socket.userId,
          assignedByName: socket.user.username,
          priority,
          status: 'pending',
          dueDate,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        };

        await redisClient.hset(`tasks:${workspaceId}`, taskId, JSON.stringify(task));
        await redisClient.expire(`tasks:${workspaceId}`, 2592000);

        io.to(workspaceId).emit('task_created', task);

        // Send notification to assigned user
        if (assignedTo && assignedTo !== socket.userId) {
          await NotificationManager.sendNotification(assignedTo, {
            type: 'task_assigned',
            title: 'New Task Assigned',
            message: `You have been assigned a new task: ${title}`,
            data: { taskId, workspaceId }
          });
        }

      } catch (error) {
        console.error('Create task error:', error);
        socket.emit('error', { message: 'Failed to create task' });
      }
    });

    // Activity Tracking
    socket.on('user_activity', async (data) => {
      try {
        const { type, workspaceId, documentId, details } = data;
        
        const activity = {
          id: uuidv4(),
          type,
          userId: socket.userId,
          username: socket.user.username,
          avatar: socket.user.avatar,
          workspaceId,
          documentId,
          details,
          timestamp: new Date().toISOString()
        };

        // Store activity
        const key = documentId ? `activity:document:${documentId}` : `activity:workspace:${workspaceId}`;
        await redisClient.lpush(key, JSON.stringify(activity));
        await redisClient.ltrim(key, 0, 99); // Keep last 100 activities
        await redisClient.expire(key, 86400); // 24 hours

        // Broadcast activity
        const room = documentId ? `document:${documentId}` : workspaceId;
        socket.to(room).emit('user_activity', activity);

      } catch (error) {
        console.error('Activity tracking error:', error);
      }
    });

  } catch (error) {
    console.error('Connection handler error:', error);
    socket.emit('error', { message: 'Connection failed' });
    socket.disconnect(true);
  }
});

// Advanced Utility Functions
async function saveDocumentState(documentId, documentState) {
  try {
    await Document.updateOne(
      { documentId },
      {
        content: documentState.content,
        version: documentState.version,
        $push: {
          changeHistory: {
            $each: documentState.operationQueue,
            $slice: -1000 // Keep last 1000 operations
          }
        },
        updatedAt: new Date()
      }
    );
    
    documentState.operationQueue = [];
    console.log(`📄 Document ${documentId} saved (version ${documentState.version})`);
  } catch (error) {
    console.error('Save document error:', error);
  }
}

// Periodic cleanup and maintenance
setInterval(async () => {
  try {
    // Clean up inactive sessions
    const cutoffTime = new Date(Date.now() - 30 * 60 * 1000); // 30 minutes
    await Session.updateMany(
      { lastPing: { $lt: cutoffTime }, isActive: true },
      { isActive: false }
    );

    // Save document states with pending operations
    for (const [documentId, state] of documentStates.entries()) {
      if (state.operationQueue.length > 0) {
        await saveDocumentState(documentId, state);
      }
    }

    // Clean up empty rooms
    for (const [roomId, users] of activeRooms.entries()) {
      if (users.size === 0) {
        activeRooms.delete(roomId);
      }
    }

    console.log(`🧹 Maintenance completed - Active connections: ${connectedUsers.size}, Active rooms: ${activeRooms.size}`);
  } catch (error) {
    console.error('Maintenance error:', error);
  }
}, 5 * 60 * 1000); // Every 5 minutes

// REST API Endpoints
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email: email.toLowerCase() });
    
    if (!user || !await bcrypt.compare(password, user.passwordHash)) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const token = jwt.sign({ userId: user.userId }, JWT_SECRET, { expiresIn: '7d' });
    
    res.json({
      token,
      user: {
        userId: user.userId,
        username: user.username,
        email: user.email,
        avatar: user.avatar,
        preferences: user.preferences
      }
    });

  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ error: 'Login failed' });
  }
});

app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, email, password } = req.body;
    
    const existingUser = await User.findOne({ 
      $or: [{ email: email.toLowerCase() }, { username }] 
    });
    
    if (existingUser) {
      return res.status(409).json({ error: 'User already exists' });
    }

    const userId = uuidv4();
    const passwordHash = await bcrypt.hash(password, 12);
    
    const user = new User({
      userId,
      username,
      email: email.toLowerCase(),
      passwordHash
    });
    
    await user.save();
    
    const token = jwt.sign({ userId }, JWT_SECRET, { expiresIn: '7d' });
    
    res.status(201).json({
      token,
      user: {
        userId,
        username,
        email: user.email,
        avatar: user.avatar,
        preferences: user.preferences
      }
    });

  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({ error: 'Registration failed' });
  }
});

app.get('/api/workspaces', async (req, res) => {
  try {
    const token = req.headers.authorization?.split(' ')[1];
    const decoded = jwt.verify(token, JWT_SECRET);
    
    const workspaces = await Workspace.find({
      $or: [
        { owner: decoded.userId },
        { 'members.userId': decoded.userId }
      ]
    }).sort({ updatedAt: -1 });
    
    res.json({ workspaces });
  } catch (error) {
    console.error('Get workspaces error:', error);
    res.status(500).json({ error: 'Failed to fetch workspaces' });
  }
});

app.post('/api/workspaces', async (req, res) => {
  try {
    const token = req.headers.authorization?.split(' ')[1];
    const decoded = jwt.verify(token, JWT_SECRET);
    const { name, description } = req.body;
    
    const workspaceId = uuidv4();
    const workspace = new Workspace({
      workspaceId,
      name,
      description,
      owner: decoded.userId,
      members: [{
        userId: decoded.userId,
        role: 'owner',
        joinedAt: new Date()
      }]
    });
    
    await workspace.save();
    res.status(201).json({ workspace });
  } catch (error) {
    console.error('Create workspace error:', error);
    res.status(500).json({ error: 'Failed to create workspace' });
  }
});

// Health check endpoint
app.get('/api/health', (req, res) => {
  res.json({
    status: 'healthy',
    timestamp: new Date().toISOString(),
    applicationId: APPLICATION_ID,
    uptime: process.uptime(),
    memory: process.memoryUsage(),
    connections: connectedUsers.size,
    activeRooms: activeRooms.size
  });
});


app.use((error, req, res, next) => {
  console.error('Express error:', error);
  res.status(500).json({ error: 'Internal server error' });
});


process.on('SIGTERM', async () => {
  console.log('🛑 Received SIGTERM, shutting down gracefully...');
  

  for (const [documentId, state] of documentStates.entries()) {
    if (state.operationQueue.length > 0) {
      await saveDocumentState(documentId, state);
    }
  }
  

  io.close();
  await mongoose.connection.close();
  await redisClient.quit();
  
  process.exit(0);
});

const PORT = process.env.PORT || 5000;
server.listen(PORT, () => {
  console.log(`🚀 Server running on port ${PORT}`);
  console.log(`📋 Application ID: ${APPLICATION_ID}`);
 
});