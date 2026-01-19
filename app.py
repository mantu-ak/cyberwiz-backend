from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
from functools import wraps
import mysql. connector
from mysql.connector import Error
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
import os
from datetime import datetime, timedelta
from dotenv import load_dotenv
import traceback
from math import radians, cos, sin, asin, sqrt
import requests

load_dotenv()

app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": "*"}})

# JWT Configuration
app.config['JWT_SECRET_KEY'] = os.getenv('JWT_SECRET_KEY', 'your-secret-key-change-this')
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(days=30)
jwt = JWTManager(app)

# File upload configuration
UPLOAD_FOLDER = 'uploads'
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}
MAX_FILE_SIZE = 5 * 1024 * 1024  # 5MB

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = MAX_FILE_SIZE

# Database configuration
DB_CONFIG = {
    'host': 'localhost',
    'database':  'cyberwiz_services',
    'user': 'root',
    'password': os. getenv('DB_PASSWORD', 'your_password'),
    'port': 3306,
}

def get_db_connection():
    try:
        connection = mysql.connector.connect(**DB_CONFIG)
        return connection
    except Error as e: 
        print(f"❌ Database connection failed: {e}")
        return None

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def haversine_distance(lat1, lon1, lat2, lon2):
    """Calculate distance between two coordinates in kilometers"""
    lat1, lon1, lat2, lon2 = map(radians, [lat1, lon1, lat2, lon2])
    dlat = lat2 - lat1
    dlon = lon2 - lon1
    a = sin(dlat/2)**2 + cos(lat1) * cos(lat2) * sin(dlon/2)**2
    c = 2 * asin(sqrt(a))
    km = 6371 * c
    return km

def role_required(roles):
    """Decorator to check user role"""
    def decorator(fn):
        @wraps(fn)
        @jwt_required()
        def wrapper(*args, **kwargs):
            try:
                current_user_id = get_jwt_identity()
                connection = get_db_connection()
                if not connection:
                    return jsonify({'success': False, 'error': 'Database connection failed'}), 500
                
                cursor = connection.cursor(dictionary=True)
                cursor.execute("SELECT user_type FROM users WHERE id = %s", (current_user_id,))
                user = cursor.fetchone()
                connection.close()
                
                if user and user['user_type'] in roles:
                    return fn(*args, **kwargs)
                return jsonify({'success': False, 'error': 'Unauthorized'}), 403
            except Exception as e:
                print(f"❌ Role check error: {e}")
                return jsonify({'success': False, 'error': 'Authorization failed'}), 403
        return wrapper
    return decorator

# ============ AUTH ENDPOINTS ============

@app. route('/api/auth/register', methods=['POST'])
def register():
    """User registration"""
    try:
        data = request.get_json()
        
        if not data or 'email' not in data or 'password' not in data:
            return jsonify({'success': False, 'error': 'Email and password required'}), 400
        
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        
        # Check if user exists
        cursor.execute("SELECT id FROM users WHERE email = %s", (data['email'],))
        if cursor.fetchone():
            return jsonify({'success': False, 'error': 'Email already exists'}), 400
        
        # Hash password and create user
        hashed_password = generate_password_hash(data['password'])
        
        cursor.execute(
            "INSERT INTO users (name, email, phone, location, user_type) VALUES (%s, %s, %s, %s, %s)",
            (
                data. get('name', ''),
                data['email'],
                data.get('phone', ''),
                data. get('location', ''),
                'user'
            )
        )
        connection.commit()
        user_id = cursor.lastrowid
        connection.close()
        
        # Create JWT token
        access_token = create_access_token(identity=user_id)
        
        return jsonify({
            'success': True,
            'message': 'User registered successfully',
            'access_token': access_token,
            'user_id': user_id
        }), 201
        
    except Exception as e:
        print(f"❌ Registration error: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/auth/login', methods=['POST'])
def login():
    """User login"""
    try:
        data = request.get_json()
        
        if not data or 'email' not in data or 'password' not in data:
            return jsonify({'success': False, 'error': 'Email and password required'}), 400
        
        connection = get_db_connection()
        cursor = connection. cursor(dictionary=True)
        
        cursor.execute("SELECT * FROM users WHERE email = %s", (data['email'],))
        user = cursor.fetchone()
        connection.close()
        
        if not user or not check_password_hash(user['password'], data['password']):
            return jsonify({'success': False, 'error': 'Invalid credentials'}), 401
        
        access_token = create_access_token(identity=user['id'])
        
        return jsonify({
            'success': True,
            'access_token': access_token,
            'user':  {
                'id': user['id'],
                'email': user['email'],
                'name': user['name'],
                'user_type': user['user_type']
            }
        })
        
    except Exception as e:
        print(f"❌ Login error: {e}")
        return jsonify({'success':  False, 'error': str(e)}), 500

@app.route('/api/auth/google-login', methods=['POST'])
def google_login():
    """Google login"""
    try:
        data = request.get_json()
        google_id = data.get('google_id')
        email = data.get('email')
        name = data.get('name')
        profile_image = data.get('profile_image')
        
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        
        # Check if user exists
        cursor. execute("SELECT * FROM users WHERE google_id = %s OR email = %s", (google_id, email))
        user = cursor.fetchone()
        
        if not user:
            # Create new user
            cursor.execute(
                "INSERT INTO users (name, email, google_id, profile_image, user_type) VALUES (%s, %s, %s, %s, %s)",
                (name, email, google_id, profile_image, 'user')
            )
            connection.commit()
            user_id = cursor. lastrowid
        else:
            user_id = user['id']
        
        connection.close()
        
        access_token = create_access_token(identity=user_id)
        
        return jsonify({
            'success': True,
            'access_token': access_token,
            'user_id': user_id
        })
        
    except Exception as e:
        print(f"❌ Google login error: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

# ============ SERVICE PROVIDER ENDPOINTS ============

@app. route('/api/service-providers/register', methods=['POST'])
@jwt_required()
def register_service_provider():
    """Register as service provider"""
    try:
        current_user_id = get_jwt_identity()
        data = request.form. to_dict()
        
        required_fields = ['business_name', 'owner_name', 'phone_number', 'location']
        if not all(field in data for field in required_fields):
            return jsonify({'success': False, 'error': 'Missing required fields'}), 400
        
        # Handle file uploads
        business_license_url = None
        business_logo_url = None
        
        if 'business_license' in request.files:
            file = request.files['business_license']
            if file and allowed_file(file.filename):
                filename = secure_filename(f"{current_user_id}_license_{file.filename}")
                file. save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
                business_license_url = f"/uploads/{filename}"
        
        if 'business_logo' in request.files:
            file = request.files['business_logo']
            if file and allowed_file(file.filename):
                filename = secure_filename(f"{current_user_id}_logo_{file.filename}")
                file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
                business_logo_url = f"/uploads/{filename}"
        
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        
        # Check if already registered
        cursor.execute("SELECT id FROM service_providers WHERE user_id = %s", (current_user_id,))
        if cursor.fetchone():
            return jsonify({'success':  False, 'error': 'Already registered as service provider'}), 400
        
        # Create service provider record
        cursor.execute(
            """INSERT INTO service_providers 
            (user_id, business_name, owner_name, owner_email, phone_number, location, 
             business_license_url, business_logo_url, description)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (
                current_user_id,
                data['business_name'],
                data['owner_name'],
                data. get('owner_email', ''),
                data['phone_number'],
                data['location'],
                business_license_url,
                business_logo_url,
                data.get('description', '')
            )
        )
        connection.commit()
        provider_id = cursor.lastrowid
        
        # Add service types
        service_type_ids = data.getlist('service_type_ids[]')
        for service_type_id in service_type_ids:
            cursor. execute(
                "INSERT INTO provider_services (provider_id, service_type_id) VALUES (%s, %s)",
                (provider_id, service_type_id)
            )
        connection.commit()
        
        # Update user type
        cursor.execute(
            "UPDATE users SET user_type = %s WHERE id = %s",
            ('service_provider', current_user_id)
        )
        connection.commit()
        connection.close()
        
        return jsonify({
            'success':  True,
            'message': 'Service provider registration submitted for approval',
            'provider_id':  provider_id
        }), 201
        
    except Exception as e:
        print(f"❌ Service provider registration error: {e}")
        traceback.print_exc()
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/service-providers/<int:provider_id>', methods=['GET'])
def get_service_provider(provider_id):
    """Get service provider details"""
    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        
        cursor.execute("""
            SELECT sp.*, u.name, u.email, u.profile_image, u.created_at as member_since
            FROM service_providers sp
            JOIN users u ON sp.user_id = u.id
            WHERE sp.id = %s AND sp.approval_status = 'approved'
        """, (provider_id,))
        
        provider = cursor.fetchone()
        
        if not provider:
            connection.close()
            return jsonify({'success': False, 'error': 'Service provider not found'}), 404
        
        # Get services
        cursor.execute("""
            SELECT st.* FROM service_types st
            JOIN provider_services ps ON st.id = ps.service_type_id
            WHERE ps.provider_id = %s
        """, (provider_id,))
        
        services = cursor.fetchall()
        provider['services'] = services
        
        connection.close()
        
        return jsonify({
            'success': True,
            'data': provider
        })
        
    except Exception as e:
        print(f"❌ Error fetching service provider: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

# ============ SERVICE REQUEST ENDPOINTS ============

@app. route('/api/service-requests', methods=['POST'])
@jwt_required()
def create_service_request():
    """Create new service request"""
    try: 
        current_user_id = get_jwt_identity()
        data = request.form.to_dict()
        
        required_fields = ['service_type_id', 'title', 'location']
        if not all(field in data for field in required_fields):
            return jsonify({'success':  False, 'error': 'Missing required fields'}), 400
        
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        
        # Create service request
        cursor.execute(
            """INSERT INTO service_requests 
            (user_id, service_type_id, title, description, location, latitude, longitude, priority)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
            (
                current_user_id,
                data['service_type_id'],
                data['title'],
                data. get('description', ''),
                data['location'],
                data. get('latitude'),
                data. get('longitude'),
                data. get('priority', 'medium')
            )
        )
        connection.commit()
        request_id = cursor.lastrowid
        
        # Handle image uploads
        if 'images' in request.files:
            files = request.files.getlist('images')
            for file in files:
                if file and allowed_file(file.filename):
                    filename = secure_filename(f"{request_id}_{file.filename}")
                    file.save(os.path. join(app.config['UPLOAD_FOLDER'], filename))
                    
                    cursor.execute(
                        """INSERT INTO service_request_images 
                        (request_id, image_url, image_type, uploaded_by)
                        VALUES (%s, %s, %s, %s)""",
                        (request_id, f"/uploads/{filename}", data.get('image_type', 'other'), current_user_id)
                    )
                    connection.commit()
        
        # Notify service providers
        cursor.execute("""
            SELECT DISTINCT sp.user_id
            FROM service_providers sp
            JOIN provider_services ps ON sp.id = ps.provider_id
            WHERE ps.service_type_id = %s AND sp.approval_status = 'approved'
        """, (data['service_type_id'],))
        
        providers = cursor.fetchall()
        for provider in providers:
            cursor.execute(
                """INSERT INTO notifications 
                (user_id, title, message, notification_type, related_id)
                VALUES (%s, %s, %s, %s, %s)""",
                (
                    provider['user_id'],
                    'New Service Request',
                    f"New {data['title']} request in your service area",
                    'request',
                    request_id
                )
            )
        connection.commit()
        
        # Notify admin
        cursor.execute("""
            SELECT id FROM users WHERE user_type = 'admin'
        """)
        admins = cursor.fetchall()
        for admin in admins:
            cursor.execute(
                """INSERT INTO notifications 
                (user_id, title, message, notification_type, related_id)
                VALUES (%s, %s, %s, %s, %s)""",
                (
                    admin['id'],
                    'New Service Request',
                    f"New service request submitted - {data['title']}",
                    'request',
                    request_id
                )
            )
        connection. commit()
        connection.close()
        
        return jsonify({
            'success':  True,
            'message': 'Service request created successfully',
            'request_id': request_id
        }), 201
        
    except Exception as e: 
        print(f"❌ Service request creation error: {e}")
        traceback.print_exc()
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/service-requests/<int:request_id>', methods=['GET'])
@jwt_required()
def get_service_request(request_id):
    """Get service request details"""
    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        
        # Get request details
        cursor.execute("""
            SELECT sr.*, u.name as customer_name, u.phone as customer_phone,
                   st.name as service_type_name
            FROM service_requests sr
            JOIN users u ON sr.user_id = u.id
            JOIN service_types st ON sr.service_type_id = st.id
            WHERE sr.id = %s
        """, (request_id,))
        
        service_request = cursor.fetchone()
        
        if not service_request:
            connection.close()
            return jsonify({'success':  False, 'error': 'Request not found'}), 404
        
        # Get images
        cursor.execute("""
            SELECT * FROM service_request_images WHERE request_id = %s
        """, (request_id,))
        
        images = cursor.fetchall()
        service_request['images'] = images
        
        # Get quotations
        cursor.execute("""
            SELECT q.*, sp.business_name, u.name as provider_name
            FROM quotations q
            JOIN service_providers sp ON q.provider_id = sp. id
            JOIN users u ON sp.user_id = u.id
            WHERE q.request_id = %s
            ORDER BY q.created_at DESC
        """, (request_id,))
        
        quotations = cursor.fetchall()
        service_request['quotations'] = quotations
        
        connection. close()
        
        return jsonify({
            'success': True,
            'data': service_request
        })
        
    except Exception as e:
        print(f"❌ Error fetching service request:  {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

# ============ QUOTATION ENDPOINTS ============

@app.route('/api/quotations', methods=['POST'])
@jwt_required()
@role_required(['service_provider'])
def create_quotation():
    """Create quotation for service request"""
    try: 
        current_user_id = get_jwt_identity()
        data = request.get_json()
        
        required_fields = ['request_id', 'amount', 'installation_days']
        if not all(field in data for field in required_fields):
            return jsonify({'success':  False, 'error': 'Missing required fields'}), 400
        
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        
        # Get service provider
        cursor.execute("SELECT id FROM service_providers WHERE user_id = %s", (current_user_id,))
        provider = cursor.fetchone()
        
        if not provider:
            connection.close()
            return jsonify({'success': False, 'error': 'Not registered as service provider'}), 403
        
        # Get service request and customer
        cursor.execute("""
            SELECT user_id, location, latitude, longitude FROM service_requests WHERE id = %s
        """, (data['request_id'],))
        
        service_request = cursor.fetchone()
        if not service_request: 
            connection.close()
            return jsonify({'success': False, 'error': 'Service request not found'}), 404
        
        # Get provider location
        cursor.execute("""
            SELECT latitude, longitude FROM service_providers WHERE id = %s
        """, (provider['id'],))
        
        provider_location = cursor.fetchone()
        
        # Calculate distance
        distance = None
        if provider_location['latitude'] and service_request['latitude']:
            distance = haversine_distance(
                float(provider_location['latitude']),
                float(provider_location['longitude']),
                float(service_request['latitude']),
                float(service_request['longitude'])
            )
        
        # Create quotation
        cursor.execute(
            """INSERT INTO quotations 
            (request_id, provider_id, user_id, amount, installation_days, distance_km, notes)
            VALUES (%s, %s, %s, %s, %s, %s, %s)""",
            (
                data['request_id'],
                provider['id'],
                service_request['user_id'],
                data['amount'],
                data['installation_days'],
                distance,
                data.get('notes', '')
            )
        )
        connection.commit()
        quotation_id = cursor.lastrowid
        
        # Notify customer
        cursor.execute(
            """INSERT INTO notifications 
            (user_id, title, message, notification_type, related_id)
            VALUES (%s, %s, %s, %s, %s)""",
            (
                service_request['user_id'],
                'New Quotation Received',
                'A service provider has sent you a quotation',
                'quotation',
                quotation_id
            )
        )
        connection.commit()
        
        # Notify admin
        cursor.execute("SELECT id FROM users WHERE user_type = 'admin'")
        admins = cursor.fetchall()
        for admin in admins: 
            cursor.execute(
                """INSERT INTO notifications 
                (user_id, title, message, notification_type, related_id)
                VALUES (%s, %s, %s, %s, %s)""",
                (
                    admin['id'],
                    'New Quotation Submitted',
                    'A service provider has submitted a quotation',
                    'quotation',
                    quotation_id
                )
            )
        connection. commit()
        connection.close()
        
        return jsonify({
            'success': True,
            'message': 'Quotation created successfully',
            'quotation_id': quotation_id
        }), 201
        
    except Exception as e:
        print(f"❌ Quotation creation error: {e}")
        traceback.print_exc()
        return jsonify({'success': False, 'error': str(e)}), 500

# ============ ADMIN ENDPOINTS ============

@app. route('/api/admin/service-providers/pending', methods=['GET'])
@jwt_required()
@role_required(['admin'])
def get_pending_providers():
    """Get pending service provider registrations"""
    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        
        cursor.execute("""
            SELECT sp.*, u.name, u.email
            FROM service_providers sp
            JOIN users u ON sp.user_id = u.id
            WHERE sp.approval_status = 'pending'
            ORDER BY sp.created_at DESC
        """)
        
        providers = cursor.fetchall()
        connection.close()
        
        return jsonify({
            'success':  True,
            'data': providers,
            'count': len(providers)
        })
        
    except Exception as e:
        print(f"❌ Error fetching pending providers:  {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/admin/service-providers/<int:provider_id>/approve', methods=['POST'])
@jwt_required()
@role_required(['admin'])
def approve_service_provider(provider_id):
    """Approve service provider"""
    try:
        current_user_id = get_jwt_identity()
        
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        
        cursor.execute("""
            UPDATE service_providers
            SET approval_status = 'approved', approved_by = %s, approved_at = NOW()
            WHERE id = %s
        """, (current_user_id, provider_id))
        connection.commit()
        
        # Notify service provider
        cursor.execute("""
            SELECT user_id FROM service_providers WHERE id = %s
        """, (provider_id,))
        
        provider = cursor.fetchone()
        
        if provider:
            cursor.execute(
                """INSERT INTO notifications 
                (user_id, title, message, notification_type)
                VALUES (%s, %s, %s, %s)""",
                (
                    provider['user_id'],
                    'Registration Approved',
                    'Congratulations! Your service provider registration has been approved.',
                    'approval'
                )
            )
            connection.commit()
        
        connection.close()
        
        return jsonify({
            'success': True,
            'message':  'Service provider approved'
        })
        
    except Exception as e:
        print(f"❌ Error approving provider: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/admin/service-providers/<int:provider_id>/reject', methods=['POST'])
@jwt_required()
@role_required(['admin'])
def reject_service_provider(provider_id):
    """Reject service provider"""
    try:
        current_user_id = get_jwt_identity()
        data = request.get_json()
        
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        
        cursor.execute("""
            UPDATE service_providers
            SET approval_status = 'rejected', rejection_reason = %s, approved_by = %s, approved_at = NOW()
            WHERE id = %s
        """, (data.get('rejection_reason', ''), current_user_id, provider_id))
        connection. commit()
        
        # Notify service provider
        cursor.execute("""
            SELECT user_id FROM service_providers WHERE id = %s
        """, (provider_id,))
        
        provider = cursor.fetchone()
        
        if provider:
            cursor.execute(
                """INSERT INTO notifications 
                (user_id, title, message, notification_type)
                VALUES (%s, %s, %s, %s)""",
                (
                    provider['user_id'],
                    'Registration Rejected',
                    f'Your service provider registration was rejected. Reason: {data. get("rejection_reason", "N/A")}',
                    'approval'
                )
            )
            connection.commit()
        
        connection.close()
        
        return jsonify({
            'success': True,
            'message': 'Service provider rejected'
        })
        
    except Exception as e:
        print(f"❌ Error rejecting provider: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

# ============ NOTIFICATIONS ENDPOINTS ============

@app. route('/api/notifications', methods=['GET'])
@jwt_required()
def get_notifications():
    """Get user notifications"""
    try:
        current_user_id = get_jwt_identity()
        
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        
        cursor.execute("""
            SELECT * FROM notifications
            WHERE user_id = %s
            ORDER BY created_at DESC
            LIMIT 50
        """, (current_user_id,))
        
        notifications = cursor.fetchall()
        connection.close()
        
        return jsonify({
            'success': True,
            'data': notifications,
            'count':  len(notifications)
        })
        
    except Exception as e: 
        print(f"❌ Error fetching notifications: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/notifications/<int:notification_id>/read', methods=['PUT'])
@jwt_required()
def mark_notification_read(notification_id):
    """Mark notification as read"""
    try: 
        current_user_id = get_jwt_identity()
        
        connection = get_db_connection()
        cursor = connection.cursor()
        
        cursor.execute("""
            UPDATE notifications
            SET is_read = TRUE
            WHERE id = %s AND user_id = %s
        """, (notification_id, current_user_id))
        connection.commit()
        connection.close()
        
        return jsonify({'success': True, 'message': 'Notification marked as read'})
        
    except Exception as e:
        print(f"❌ Error marking notification:  {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

# ============ SERVICE TYPES ENDPOINTS ============

@app. route('/api/service-types', methods=['GET'])
def get_service_types():
    """Get all available service types"""
    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        
        cursor.execute("SELECT * FROM service_types WHERE is_active = TRUE")
        types = cursor.fetchall()
        connection.close()
        
        return jsonify({
            'success': True,
            'data':  types
        })
        
    except Exception as e:
        print(f"❌ Error fetching service types: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

if __name__ == '__main__': 
    print("🚀 Starting Cyberwiz Services Backend - 2025-12-20")
    print("👨‍💻 Developer: mantu-ak")
    print("🔗 API Available at: http://0.0.0.0:5000")
    app.run(debug=True, host='0.0.0.0', port=5000)