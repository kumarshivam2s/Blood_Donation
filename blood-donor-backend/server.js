const express = require('express');
const cors = require('cors');
const { createClient } = require('@supabase/supabase-js');
const twilio = require('twilio');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json());

// Initialize Supabase client
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY
);

// Initialize Twilio client
const twilioClient = twilio(
  process.env.TWILIO_ACCOUNT_SID,
  process.env.TWILIO_AUTH_TOKEN
);

// Middleware to verify JWT token
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }

  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ error: 'Invalid or expired token' });
    }
    req.user = user;
    next();
  });
};

// Health check endpoint
app.get('/api/health', (req, res) => {
  res.json({ status: 'OK', message: 'Blood Donor API is running' });
});

// ============================================
// AUTHENTICATION ENDPOINTS
// ============================================

// Signup
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { email, password, full_name, phone } = req.body;

    if (!email || !password || !full_name || !phone) {
      return res.status(400).json({ error: 'All fields are required' });
    }

    // Check if user already exists
    const { data: existingUser } = await supabase
      .from('users')
      .select('id')
      .eq('email', email)
      .single();

    if (existingUser) {
      return res.status(400).json({ error: 'User already exists' });
    }

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);

    // Create user
    const { data: user, error } = await supabase
      .from('users')
      .insert([{
        email,
        password: hashedPassword,
        full_name,
        phone
      }])
      .select()
      .single();

    if (error) throw error;

    // Generate JWT token
    const token = jwt.sign(
      { id: user.id, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.json({
      success: true,
      message: 'Account created successfully',
      token,
      user: {
        id: user.id,
        email: user.email,
        full_name: user.full_name,
        phone: user.phone
      }
    });
  } catch (error) {
    console.error('Signup error:', error);
    res.status(400).json({ error: error.message });
  }
});

// Login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password required' });
    }

    // Find user
    const { data: user, error } = await supabase
      .from('users')
      .select('*')
      .eq('email', email)
      .single();

    if (error || !user) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Verify password
    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Generate JWT token
    const token = jwt.sign(
      { id: user.id, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: '7d' }
    );

    // Check if user is also a donor
    const { data: donor } = await supabase
      .from('donors')
      .select('*')
      .eq('email', email)
      .single();

    res.json({
      success: true,
      token,
      user: {
        id: user.id,
        email: user.email,
        full_name: user.full_name,
        phone: user.phone,
        is_donor: !!donor,
        donor_id: donor?.id
      }
    });
  } catch (error) {
    console.error('Login error:', error);
    res.status(400).json({ error: error.message });
  }
});

// Get current user profile
app.get('/api/auth/me', authenticateToken, async (req, res) => {
  try {
    const { data: user, error } = await supabase
      .from('users')
      .select('id, email, full_name, phone, created_at')
      .eq('id', req.user.id)
      .single();

    if (error) throw error;

    // Check if user is a donor
    const { data: donor } = await supabase
      .from('donors')
      .select('*')
      .eq('email', user.email)
      .single();

    res.json({
      user: {
        ...user,
        is_donor: !!donor,
        donor_profile: donor
      }
    });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

// ============================================
// DONOR ENDPOINTS
// ============================================

// Register as donor (requires authentication)
app.post('/api/donors/register', authenticateToken, async (req, res) => {
  try {
    const { 
      blood_group, date_of_birth, 
      latitude, longitude, address, city, state, gender, weight 
    } = req.body;

    // Get user details
    const { data: user } = await supabase
      .from('users')
      .select('full_name, email, phone')
      .eq('id', req.user.id)
      .single();

    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    // Check if already registered as donor
    const { data: existingDonor } = await supabase
      .from('donors')
      .select('id')
      .eq('email', user.email)
      .single();

    if (existingDonor) {
      return res.status(400).json({ error: 'Already registered as donor' });
    }

    const { data, error } = await supabase
      .from('donors')
      .insert([{
        full_name: user.full_name,
        email: user.email,
        phone: user.phone,
        blood_group,
        date_of_birth,
        location: `POINT(${longitude} ${latitude})`,
        address,
        city,
        state,
        gender,
        weight,
        user_id: req.user.id
      }])
      .select();

    if (error) throw error;
    
    res.json({ 
      success: true, 
      message: 'Donor registration successful',
      donor: data[0] 
    });
  } catch (error) {
    console.error('Registration error:', error);
    res.status(400).json({ error: error.message });
  }
});

// Search nearby donors
app.post('/api/donors/search', async (req, res) => {
  try {
    const { blood_group, latitude, longitude, radius_km = 10 } = req.body;

    if (!blood_group || !latitude || !longitude) {
      return res.status(400).json({ error: 'Missing required search parameters' });
    }

    const { data, error } = await supabase.rpc('search_nearby_donors', {
      search_lat: latitude,
      search_lng: longitude,
      search_radius: radius_km * 1000,
      search_blood_group: blood_group
    });

    if (error) throw error;
    
    res.json({ 
      success: true,
      count: data.length,
      donors: data 
    });
  } catch (error) {
    console.error('Search error:', error);
    res.status(400).json({ error: error.message });
  }
});

// Get donor dashboard data
app.get('/api/donors/dashboard', authenticateToken, async (req, res) => {
  try {
    const { data: donor, error } = await supabase
      .from('donors')
      .select('*')
      .eq('user_id', req.user.id)
      .single();

    if (error) throw error;

    res.json({ donor });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

// Update donor availability
app.patch('/api/donors/availability', authenticateToken, async (req, res) => {
  try {
    const { is_available } = req.body;

    const { data, error } = await supabase
      .from('donors')
      .update({ is_available })
      .eq('user_id', req.user.id)
      .select();

    if (error) throw error;
    res.json({ success: true, donor: data[0] });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

// ============================================
// BLOOD REQUEST ENDPOINTS
// ============================================

// Create blood request (requires authentication)
app.post('/api/requests/create', authenticateToken, async (req, res) => {
  try {
    const { 
      blood_group, urgency, hospital_name, 
      latitude, longitude, address, city, units_needed, notes
    } = req.body;

    // Get user details
    const { data: user } = await supabase
      .from('users')
      .select('full_name, phone')
      .eq('id', req.user.id)
      .single();

    const { data: request, error: reqError } = await supabase
      .from('blood_requests')
      .insert([{
        requester_name: user.full_name,
        requester_phone: user.phone,
        blood_group,
        urgency: urgency || 'normal',
        hospital_name,
        location: `POINT(${longitude} ${latitude})`,
        address,
        city,
        units_needed: units_needed || 1,
        notes,
        user_id: req.user.id
      }])
      .select()
      .single();

    if (reqError) throw reqError;

    // Find nearby donors
    const { data: donors } = await supabase.rpc('search_nearby_donors', {
      search_lat: latitude,
      search_lng: longitude,
      search_radius: 15000,
      search_blood_group: blood_group
    });

    // Send SMS to top 10 nearest donors
    let smsCount = 0;
    const smsPromises = donors.slice(0, 10).map(async (donor) => {
      try {
        const message = `🩸 URGENT: ${blood_group} blood needed at ${hospital_name}. ` +
                       `Contact: ${user.phone}. You're ${donor.distance_km.toFixed(1)}km away.`;
        
        await sendSMS(donor.phone, message);
        
        await supabase.from('notifications').insert([{
          donor_id: donor.id,
          request_id: request.id,
          message,
          sent_via: 'SMS',
          status: 'sent'
        }]);
        
        smsCount++;
      } catch (error) {
        console.error('SMS failed for donor:', donor.phone);
      }
    });

    await Promise.allSettled(smsPromises);

    res.json({ 
      success: true, 
      message: 'Blood request created',
      request,
      donors_found: donors.length,
      sms_sent: smsCount
    });
  } catch (error) {
    console.error('Request creation error:', error);
    res.status(400).json({ error: error.message });
  }
});

// Get user's blood requests
app.get('/api/requests/my-requests', authenticateToken, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('blood_requests')
      .select('*')
      .eq('user_id', req.user.id)
      .order('created_at', { ascending: false });

    if (error) throw error;
    res.json({ requests: data });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

// Helper function to send SMS
async function sendSMS(to, message) {
  try {
    const phoneNumber = to.startsWith('+') ? to : `+91${to}`;
    
    const result = await twilioClient.messages.create({
      body: message,
      from: process.env.TWILIO_PHONE_NUMBER,
      to: phoneNumber
    });
    
    console.log('SMS sent:', result.sid);
    return true;
  } catch (error) {
    console.error('SMS Error:', error);
    throw error;
  }
}

// Start server
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`Blood Donor API running on port ${PORT}`);
  console.log(`Health check: http://localhost:${PORT}/api/health`);
});