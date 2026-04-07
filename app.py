"""
Event Management System - Flask Web Application

Features:
- Welcome page with navigation to User and Organizer portals
- User portal with Sign In and Sign Up forms with password hashing
- Organizer portal with Sign In and Sign Up forms with password hashing
- MySQL database connection using mysql-connector-python
- Secure password hashing using bcrypt

Usage:
1. Install dependencies: pip install flask flask-bcrypt mysql-connector-python
2. Update database credentials in DB_CONFIG
3. Run: python app.py
4. Visit: http://localhost:5000
"""

from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify
from flask_bcrypt import Bcrypt
import mysql.connector
from mysql.connector import Error
import secrets
import os

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)  # Change this in production
bcrypt = Bcrypt(app)  # Initialize Bcrypt for password hashing

# Database configuration (override via environment variables if provided)
DB_CONFIG = {
    'host': os.getenv('DB_HOST', 'localhost'),
    'user': os.getenv('DB_USER', 'root'),
    'password': os.getenv('DB_PASSWORD', ''),
    'database': os.getenv('DB_NAME', 'EVENT_MANAGEMENT_DB'),
    'port': int(os.getenv('DB_PORT', '3306')),
}


def get_db_connection():
    """Create and return a MySQL database connection."""
    try:
        connection = mysql.connector.connect(**DB_CONFIG)
        if connection.is_connected():
            print("Successfully connected to MySQL database")
        return connection
    except Error as e:
        print(f"Error connecting to MySQL: {e}")
        return None


# ============== WELCOME PAGE ==============

@app.route('/')
def index():
    """Welcome page - entry point for the application."""
    return render_template('index.html')


# ============== USER PORTAL ROUTES ==============

@app.route('/user/portal')
def user_portal():
    """User portal page with sign-in and sign-up forms."""
    return render_template('user_portal.html')


@app.route('/user/login', methods=['POST'])
def user_login():
    """Handle user sign-in form submission."""
    email = request.form.get('email')
    password = request.form.get('password')

    if not email or not password:
        flash('Please provide both email and password.', 'error')
        return redirect(url_for('user_portal'))

    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        if connection is None:
            flash('Database connection failed. Please try again later.', 'error')
            return redirect(url_for('user_portal'))

        cursor = connection.cursor(dictionary=True)
        cursor.execute(
            "SELECT USER_ID, NAME, EMAIL, PASSWORD_HASH FROM USERS WHERE EMAIL = %s",
            (email,)
        )
        row = cursor.fetchone()
        if not row:
            flash('No user found with that email.', 'error')
            return redirect(url_for('user_portal'))

        stored_hash = row.get('PASSWORD_HASH')
        if not stored_hash or not bcrypt.check_password_hash(stored_hash, password):
            flash('Incorrect password. Please try again.', 'error')
            return redirect(url_for('user_portal'))

        # Successful login: set session
        session['user_id'] = row['USER_ID']
        session['name'] = row['NAME']
        flash('Logged in successfully!', 'success')
        return redirect(url_for('dashboard'))
    except Error as e:
        print(f"User login error: {e}")
        flash('An error occurred. Please try again.', 'error')
        return redirect(url_for('user_portal'))
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()


@app.route('/user/signup', methods=['POST'])
def user_signup():
    """Handle user sign-up form submission with password hashing and database insertion."""
    # Get form data
    name = request.form.get('name')
    email = request.form.get('email')
    password = request.form.get('password')
    phone = request.form.get('phone')
    
    # Validate required fields
    if not all([name, email, password, phone]):
        flash('All fields are required!', 'error')
        return redirect(url_for('user_portal'))
    
    # Hash the password using bcrypt
    password_hash = bcrypt.generate_password_hash(password).decode('utf-8')
    
    # Connect to database and insert user
    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        if connection is None:
            flash('Database connection failed. Please try again later.', 'error')
            return redirect(url_for('user_portal'))
        
        cursor = connection.cursor()
        
        # Insert query for USERS table
        insert_query = """
            INSERT INTO USERS (NAME, EMAIL, PASSWORD_HASH, PHONE_NUMBER)
            VALUES (%s, %s, %s, %s)
        """
        cursor.execute(insert_query, (name, email, password_hash, phone))
        connection.commit()
        
        print(f"User signup successful - Name: {name}, Email: {email}")
        flash('Account created successfully! Please sign in.', 'success')
        return redirect(url_for('user_portal'))
        
    except mysql.connector.IntegrityError as e:
        # Handle duplicate email or phone number
        if 'Duplicate entry' in str(e):
            if 'EMAIL' in str(e).upper():
                flash('This email is already registered. Please sign in or use a different email.', 'error')
            elif 'PHONE' in str(e).upper():
                flash('This phone number is already registered. Please use a different number.', 'error')
            else:
                flash('This account already exists. Please sign in.', 'error')
        else:
            flash('Registration failed. Please check your information.', 'error')
        print(f"User signup error - IntegrityError: {e}")
        return redirect(url_for('user_portal'))
        
    except Error as e:
        flash('An error occurred during registration. Please try again.', 'error')
        print(f"User signup error - MySQL Error: {e}")
        return redirect(url_for('user_portal'))
        
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()


# ============== USER DASHBOARD ==============
@app.route('/dashboard')
def dashboard():
    """Display user dashboard with registered events and available events."""
    if 'user_id' not in session:
        flash('Please log in to access the dashboard.', 'error')
        return redirect(url_for('user_portal'))

    user_id = session['user_id']

    connection = None
    cursor = None
    my_events = []
    available_events = []
    completed_events = []
    
    try:
        connection = get_db_connection()
        if connection is None:
            flash('Database connection failed. Please try again later.', 'error')
            return redirect(url_for('user_portal'))

        cursor = connection.cursor(dictionary=True)

        # Query 1: Get user's registered events (only CONFIRMED registrations for upcoming/ongoing events)
        my_events_query = """
            SELECT e.EVENT_ID, e.NAME, e.EVENT_DATE, e.EVENT_TIME, e.DESCRIPTION, r.REGISTRATION_ID
            FROM EVENT e
            JOIN REGISTRATION r ON e.EVENT_ID = r.EVENT_ID
            WHERE r.USER_ID = %s AND r.STATUS = 'CONFIRMED'
              AND e.STATUS = 'SCHEDULED'
            ORDER BY e.EVENT_DATE, e.EVENT_TIME
        """
        cursor.execute(my_events_query, (user_id,))
        my_events = cursor.fetchall() or []

        # Query 1b: Get ALL completed events (both attended and not attended)
        completed_events_query = """
            SELECT 
                e.EVENT_ID, 
                e.NAME, 
                e.EVENT_DATE, 
                e.EVENT_TIME, 
                e.DESCRIPTION,
                e.PRICE,
                CASE 
                    WHEN r.REGISTRATION_ID IS NOT NULL AND r.STATUS = 'CONFIRMED' THEN 'ATTENDED'
                    WHEN r.REGISTRATION_ID IS NOT NULL AND r.STATUS = 'CANCELLED' THEN 'CANCELLED'
                    ELSE 'NOT ATTENDED'
                END AS ATTENDANCE_STATUS
            FROM EVENT e
            LEFT JOIN REGISTRATION r ON e.EVENT_ID = r.EVENT_ID AND r.USER_ID = %s
            WHERE (e.STATUS = 'COMPLETED' OR CONCAT(e.EVENT_DATE, ' ', e.EVENT_TIME) < NOW())
            ORDER BY e.EVENT_DATE DESC, e.EVENT_TIME DESC
        """
        cursor.execute(completed_events_query, (user_id,))
        completed_events = cursor.fetchall() or []

        # Query 2: Get available events (not registered, scheduled, with spots left)
        # Using fn_GetAvailableSpots function
        available_events_query = """
            SELECT 
                e.EVENT_ID,
                e.NAME,
                e.DESCRIPTION,
                e.EVENT_DATE,
                e.EVENT_TIME,
                e.PRICE,
                fn_GetAvailableSpots(e.EVENT_ID) AS spots_left
            FROM EVENT e
            WHERE TRIM(UPPER(e.STATUS)) = 'SCHEDULED'
              AND e.EVENT_ID NOT IN (
                  SELECT EVENT_ID FROM REGISTRATION WHERE USER_ID = %s
              )
            ORDER BY e.EVENT_DATE, e.EVENT_TIME
        """
        cursor.execute(available_events_query, (user_id,))
        available_events = cursor.fetchall() or []

    except Error as e:
        print(f"Dashboard error: {e}")
        flash('Failed to load dashboard data.', 'error')
        return redirect(url_for('user_portal'))
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()

    return render_template('user_dashboard.html', my_events=my_events, available_events=available_events, completed_events=completed_events)


# ============== USER REGISTRATION (PAY NOW) ==============
@app.route('/complete-registration', methods=['POST'])
def complete_registration():
    """Handle event registration by calling stored procedure sp_RegisterUserForEvent."""
    if 'user_id' not in session:
        flash('Please log in to register for events.', 'error')
        return redirect(url_for('user_portal'))

    user_id = session['user_id']
    event_id = request.form.get('event_id')
    price = request.form.get('price')
    payment_mode = request.form.get('payment_mode', 'CARD')  # Get payment mode from modal

    if not event_id or not price:
        flash('Missing event information.', 'error')
        return redirect(url_for('dashboard'))

    # Convert to proper types
    try:
        event_id_int = int(event_id)
        price_float = float(price)
    except ValueError:
        flash('Invalid event or price data.', 'error')
        return redirect(url_for('dashboard'))

    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        if connection is None:
            flash('Database connection failed. Please try again later.', 'error')
            return redirect(url_for('dashboard'))

        cursor = connection.cursor()
        
        # Call stored procedure: sp_RegisterUserForEvent(user_id, event_id, amount, mode)
        cursor.callproc('sp_RegisterUserForEvent', [user_id, event_id_int, price_float, payment_mode])
        connection.commit()
        
        flash('Registration successful! Payment processed.', 'success')
    except Error as e:
        print(f"Registration error: {e}")
        flash('Registration failed. Please try again.', 'error')
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()

    return redirect(url_for('dashboard'))


# ============== CANCEL REGISTRATION ==============
@app.route('/registration/cancel', methods=['POST'])
def cancel_registration():
    """Handle user cancelling their event registration."""
    if 'user_id' not in session:
        flash('Please log in to cancel a registration.', 'error')
        return redirect(url_for('user_portal'))

    user_id = session['user_id']
    registration_id = request.form.get('registration_id')

    if not registration_id:
        flash('Missing registration information.', 'error')
        return redirect(url_for('dashboard'))

    # Convert to proper type
    try:
        registration_id_int = int(registration_id)
    except ValueError:
        flash('Invalid registration data.', 'error')
        return redirect(url_for('dashboard'))

    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        if connection is None:
            flash('Database connection failed. Please try again later.', 'error')
            return redirect(url_for('dashboard'))

        cursor = connection.cursor(dictionary=True)
        
        # Security check: Verify this registration belongs to the logged-in user
        cursor.execute(
            "SELECT USER_ID, PAYMENT_ID, EVENT_ID FROM REGISTRATION WHERE REGISTRATION_ID = %s",
            (registration_id_int,)
        )
        reg = cursor.fetchone()
        
        if not reg:
            flash('Registration not found.', 'error')
            return redirect(url_for('dashboard'))
        
        if int(reg['USER_ID']) != int(user_id):
            flash('You are not authorized to cancel this registration.', 'error')
            return redirect(url_for('dashboard'))

        # Check if event starts in less than 24 hours
        cursor.execute("""
            SELECT TIMESTAMPDIFF(HOUR, NOW(), CONCAT(EVENT_DATE, ' ', EVENT_TIME)) AS hours_until_event
            FROM EVENT 
            WHERE EVENT_ID = %s
        """, (reg['EVENT_ID'],))
        time_check = cursor.fetchone()
        
        if time_check and time_check['hours_until_event'] is not None:
            if time_check['hours_until_event'] < 24:
                flash('Cannot cancel registration for events starting in less than 24 hours.', 'error')
                return redirect(url_for('dashboard'))

        # Start transaction to update both registration and payment
        cursor.close()
        cursor = connection.cursor()
        
        # Update registration status to CANCELLED
        cursor.execute(
            "UPDATE REGISTRATION SET STATUS = 'CANCELLED' WHERE REGISTRATION_ID = %s",
            (registration_id_int,)
        )
        
        # Update payment status to REFUNDED (if payment exists)
        if reg.get('PAYMENT_ID'):
            cursor.execute(
                "UPDATE PAYMENT SET STATUS = 'REFUNDED' WHERE PAYMENT_ID = %s",
                (reg['PAYMENT_ID'],)
            )
        
        connection.commit()
        flash('Your registration has been successfully cancelled and refunded.', 'success')
        
    except Error as e:
        if connection:
            connection.rollback()
        print(f"Cancel registration error: {e}")
        flash('Failed to cancel registration. Please try again.', 'error')
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()

    return redirect(url_for('dashboard'))


# ============== ORGANIZER PORTAL ROUTES ==============

@app.route('/organizer/portal')
def organizer_portal():
    """Organizer portal page with sign-in and sign-up forms."""
    return render_template('organizer_portal.html')


@app.route('/organizer/login', methods=['POST'])
def organizer_login():
    """Handle organizer sign-in form submission."""
    email = request.form.get('email')
    password = request.form.get('password')

    if not email or not password:
        flash('Please provide both email and password.', 'error')
        return redirect(url_for('organizer_portal'))

    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        if connection is None:
            flash('Database connection failed. Please try again later.', 'error')
            return redirect(url_for('organizer_portal'))

        cursor = connection.cursor(dictionary=True)
        cursor.execute(
            "SELECT ORGANIZER_ID, NAME, EMAIL, PASSWORD_HASH FROM ORGANIZER WHERE EMAIL = %s",
            (email,)
        )
        row = cursor.fetchone()
        if not row:
            flash('No organizer found with that email.', 'error')
            return redirect(url_for('organizer_portal'))

        stored_hash = row.get('PASSWORD_HASH')
        if not stored_hash or not bcrypt.check_password_hash(stored_hash, password):
            flash('Incorrect password. Please try again.', 'error')
            return redirect(url_for('organizer_portal'))

        # Successful login: set session
        session['organizer_id'] = row['ORGANIZER_ID']
        session['name'] = row['NAME']
        flash('Logged in successfully.', 'success')
        return redirect(url_for('organizer_dashboard'))
    except Error as e:
        print(f"Organizer login error: {e}")
        flash('An error occurred. Please try again.', 'error')
        return redirect(url_for('organizer_portal'))
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()


@app.route('/organizer/signup', methods=['POST'])
def organizer_signup():
    """Handle organizer sign-up form submission with password hashing and database insertion."""
    # Get form data
    name = request.form.get('name')
    email = request.form.get('email')
    password = request.form.get('password')
    phone = request.form.get('phone')
    
    # Validate required fields
    if not all([name, email, password, phone]):
        flash('All fields are required!', 'error')
        return redirect(url_for('organizer_portal'))
    
    # Hash the password using bcrypt
    password_hash = bcrypt.generate_password_hash(password).decode('utf-8')
    
    # Connect to database and insert organizer
    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        if connection is None:
            flash('Database connection failed. Please try again later.', 'error')
            return redirect(url_for('organizer_portal'))
        
        cursor = connection.cursor()
        
        # Insert query for ORGANIZER table
        insert_query = """
            INSERT INTO ORGANIZER (NAME, EMAIL, PASSWORD_HASH, PHONE_NUMBER)
            VALUES (%s, %s, %s, %s)
        """
        cursor.execute(insert_query, (name, email, password_hash, phone))
        connection.commit()
        
        print(f"Organizer signup successful - Name: {name}, Email: {email}")
        flash('Account created successfully! Please sign in.', 'success')
        return redirect(url_for('organizer_portal'))
        
    except mysql.connector.IntegrityError as e:
        # Handle duplicate email or phone number
        if 'Duplicate entry' in str(e):
            if 'EMAIL' in str(e).upper():
                flash('This email is already registered. Please sign in or use a different email.', 'error')
            elif 'PHONE' in str(e).upper():
                flash('This phone number is already registered. Please use a different number.', 'error')
            else:
                flash('This account already exists. Please sign in.', 'error')
        else:
            flash('Registration failed. Please check your information.', 'error')
        print(f"Organizer signup error - IntegrityError: {e}")
        return redirect(url_for('organizer_portal'))
        
    except Error as e:
        flash('An error occurred during registration. Please try again.', 'error')
        print(f"Organizer signup error - MySQL Error: {e}")
        return redirect(url_for('organizer_portal'))
        
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()


# ============== ORGANIZER DASHBOARD ==============
@app.route('/organizer/dashboard')
def organizer_dashboard():
    """Display organizer dashboard with events and create-event form."""
    if 'organizer_id' not in session:
        flash('Please log in to access the dashboard.', 'error')
        return redirect(url_for('organizer_portal'))

    org_id = session['organizer_id']

    connection = None
    cursor = None
    events = []
    venues = []
    try:
        connection = get_db_connection()
        if connection is None:
            flash('Database connection failed. Please try again later.', 'error')
            return redirect(url_for('organizer_portal'))
        # 1) Fetch events with correlated subqueries for counts, spots and revenue
        # This single complex query demonstrates nested and correlated subqueries
        events_query = """
            SELECT  
                e.EVENT_ID, e.NAME, e.DESCRIPTION, e.EVENT_DATE, e.EVENT_TIME,
                e.TOTAL_SLOTS, e.PRICE, e.VENUE_ID, v.NAME AS VENUE_NAME,
                COALESCE(reg.cnt, 0) AS confirmed_count,
                e.TOTAL_SLOTS - COALESCE(reg.cnt, 0) AS spots_left,
                COALESCE(pay.amount, 0) AS revenue
            FROM EVENT e
            LEFT JOIN VENUE v ON e.VENUE_ID = v.VENUE_ID
            LEFT JOIN (
                SELECT EVENT_ID, COUNT(*) AS cnt
                FROM REGISTRATION
                WHERE STATUS = 'CONFIRMED'
                GROUP BY EVENT_ID
            ) reg ON reg.EVENT_ID = e.EVENT_ID
            LEFT JOIN (
                SELECT r.EVENT_ID, SUM(p.AMOUNT) AS amount
                FROM REGISTRATION r
                JOIN PAYMENT p ON p.PAYMENT_ID = r.PAYMENT_ID
                WHERE p.STATUS = 'CAPTURED'
                GROUP BY r.EVENT_ID
            ) pay ON pay.EVENT_ID = e.EVENT_ID
            WHERE e.ORGANIZER_ID = %s AND TRIM(UPPER(e.STATUS)) = 'SCHEDULED'
            ORDER BY e.EVENT_DATE, e.EVENT_TIME
        """

        cursor = connection.cursor(dictionary=True)
        cursor.execute(events_query, (org_id,))
        events = cursor.fetchall() or []

        # 2) Fetch top revenue event using a simpler query with subquery
        # This demonstrates a query with aggregation, joins, and ordering
        top_revenue_query = """
            SELECT 
                e.EVENT_ID, e.NAME, e.DESCRIPTION, e.EVENT_DATE, e.EVENT_TIME,
                e.TOTAL_SLOTS, e.PRICE, v.NAME AS VENUE_NAME,
                COALESCE(reg.cnt, 0) AS total_attendees,
                COALESCE(pay.total_revenue, 0) AS total_revenue
            FROM EVENT e
            LEFT JOIN VENUE v ON e.VENUE_ID = v.VENUE_ID
            LEFT JOIN (
                SELECT EVENT_ID, COUNT(*) AS cnt
                FROM REGISTRATION
                WHERE STATUS = 'CONFIRMED'
                GROUP BY EVENT_ID
            ) reg ON reg.EVENT_ID = e.EVENT_ID
            LEFT JOIN (
                SELECT r.EVENT_ID, SUM(p.AMOUNT) AS total_revenue
                FROM REGISTRATION r
                JOIN PAYMENT p ON p.PAYMENT_ID = r.PAYMENT_ID
                WHERE p.STATUS = 'CAPTURED'
                GROUP BY r.EVENT_ID
            ) pay ON pay.EVENT_ID = e.EVENT_ID
            WHERE e.ORGANIZER_ID = %s AND e.STATUS = 'SCHEDULED'
            ORDER BY COALESCE(pay.total_revenue, 0) DESC, e.EVENT_DATE DESC
            LIMIT 1
        """
        cursor.execute(top_revenue_query, (org_id,))
        top_revenue_event = cursor.fetchone()

        # 3) Fetch venues for the dropdown
        cursor.execute("SELECT VENUE_ID, NAME FROM VENUE ORDER BY NAME")
        venues = cursor.fetchall() or []

    except Error as e:
        print(f"Dashboard error: {e}")
        flash('Failed to load dashboard data.', 'error')
        return redirect(url_for('organizer_portal'))
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()

    return render_template('organizer_dashboard.html', events=events, venues=venues, top_revenue_event=top_revenue_event)


# ============== GET AVAILABLE VENUES (AJAX) ==============
@app.route('/venues/available', methods=['GET'])
def get_available_venues():
    """Return venues that are not booked for the specified date and time."""
    if 'organizer_id' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    
    event_date = request.args.get('event_date')
    event_time = request.args.get('event_time')
    exclude_event_id = request.args.get('exclude_event_id')  # Exclude this event's current venue from conflicts
    
    if not event_date or not event_time:
        # If no date/time provided, return all venues
        connection = None
        cursor = None
        try:
            connection = get_db_connection()
            if connection is None:
                return jsonify({'error': 'Database connection failed'}), 500
            
            cursor = connection.cursor(dictionary=True)
            cursor.execute("SELECT VENUE_ID, NAME FROM VENUE ORDER BY NAME")
            venues = cursor.fetchall() or []
            return jsonify({'venues': venues}), 200
        except Error as e:
            print(f"Get venues error: {e}")
            return jsonify({'error': 'Failed to fetch venues'}), 500
        finally:
            if cursor:
                cursor.close()
            if connection and connection.is_connected():
                connection.close()
    
    # Fetch venues that are NOT already booked for this date/time
    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        if connection is None:
            return jsonify({'error': 'Database connection failed'}), 500
        
        cursor = connection.cursor(dictionary=True)
        
        # Get venues that don't have any SCHEDULED event within 24 hours of the requested time
        # When changing venue, exclude the current event from conflict check
        if exclude_event_id:
            query = """
                SELECT v.VENUE_ID, v.NAME
                FROM VENUE v
                WHERE v.VENUE_ID NOT IN (
                    SELECT e.VENUE_ID
                    FROM EVENT e
                    WHERE e.STATUS = 'SCHEDULED'
                      AND e.EVENT_ID != %s
                      AND ABS(TIMESTAMPDIFF(HOUR, CONCAT(e.EVENT_DATE, ' ', e.EVENT_TIME), CONCAT(%s, ' ', %s))) < 24
                )
                ORDER BY v.NAME
            """
            cursor.execute(query, (exclude_event_id, event_date, event_time))
        else:
            # For creating new events, exclude venues within 24 hours
            query = """
                SELECT v.VENUE_ID, v.NAME
                FROM VENUE v
                WHERE v.VENUE_ID NOT IN (
                    SELECT e.VENUE_ID
                    FROM EVENT e
                    WHERE e.STATUS = 'SCHEDULED'
                      AND ABS(TIMESTAMPDIFF(HOUR, CONCAT(e.EVENT_DATE, ' ', e.EVENT_TIME), CONCAT(%s, ' ', %s))) < 24
                )
                ORDER BY v.NAME
            """
            cursor.execute(query, (event_date, event_time))
        
        venues = cursor.fetchall() or []
        
        return jsonify({'venues': venues}), 200
        
    except Error as e:
        print(f"Get available venues error: {e}")
        return jsonify({'error': 'Failed to fetch available venues'}), 500
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()


# ============== CREATE EVENT ==============
@app.route('/event/create', methods=['POST'])
def create_event():
    if 'organizer_id' not in session:
        flash('Please log in to create an event.', 'error')
        return redirect(url_for('organizer_portal'))

    org_id = session['organizer_id']

    name = request.form.get('name')
    description = request.form.get('description')
    event_date = request.form.get('event_date')  # Expect YYYY-MM-DD
    event_time = request.form.get('event_time')  # Expect HH:MM
    venue_id = request.form.get('venue_id')
    total_slots = request.form.get('total_slots')
    price = request.form.get('price')

    # Basic validation
    if not all([name, event_date, event_time, venue_id, total_slots, price]):
        flash('Please fill in all required fields.', 'error')
        return redirect(url_for('organizer_dashboard'))

    # Convert numeric fields
    try:
        total_slots_int = int(total_slots)
        price_val = float(price)
    except ValueError:
        flash('Total slots must be a number and price must be a valid number.', 'error')
        return redirect(url_for('organizer_dashboard'))

    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        if connection is None:
            flash('Database connection failed. Please try again later.', 'error')
            return redirect(url_for('organizer_dashboard'))

        insert_sql = """
            INSERT INTO EVENT (NAME, DESCRIPTION, EVENT_DATE, EVENT_TIME, VENUE_ID, TOTAL_SLOTS, PRICE, ORGANIZER_ID, STATUS)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'SCHEDULED')
        """
        cursor = connection.cursor()
        cursor.execute(
            insert_sql,
            (name, description, event_date, event_time, venue_id, total_slots_int, price_val, org_id)
        )
        connection.commit()
        flash('Event created successfully!', 'success')
    except Error as e:
        print(f"Create event error: {e}")
        flash('Failed to create event. Please try again.', 'error')
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()

    return redirect(url_for('organizer_dashboard'))


# ============== CHANGE EVENT VENUE ==============
@app.route('/event/change-venue', methods=['POST'])
def change_event_venue():
    """Allow an organizer to change the venue of their event."""
    if 'organizer_id' not in session:
        flash('Please log in to change event venue.', 'error')
        return redirect(url_for('organizer_portal'))

    org_id = session['organizer_id']
    event_id = request.form.get('event_id')
    new_venue_id = request.form.get('new_venue_id')
    
    if not event_id or not new_venue_id:
        flash('Missing event or venue information.', 'error')
        return redirect(url_for('organizer_dashboard'))

    try:
        event_id_int = int(event_id)
        new_venue_id_int = int(new_venue_id)
    except ValueError:
        flash('Invalid event or venue id.', 'error')
        return redirect(url_for('organizer_dashboard'))

    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        if connection is None:
            flash('Database connection failed. Please try again later.', 'error')
            return redirect(url_for('organizer_dashboard'))

        cursor = connection.cursor(dictionary=True)

        # Security check: ensure the event belongs to this organizer
        cursor.execute("SELECT ORGANIZER_ID, EVENT_DATE, EVENT_TIME, VENUE_ID FROM EVENT WHERE EVENT_ID = %s", (event_id_int,))
        row = cursor.fetchone()
        if not row:
            flash('Event not found.', 'error')
            return redirect(url_for('organizer_dashboard'))

        if int(row['ORGANIZER_ID']) != int(org_id):
            flash('You are not authorized to modify this event.', 'error')
            return redirect(url_for('organizer_dashboard'))

        # Check if the new venue is available for this date/time
        cursor.execute("""
            SELECT COUNT(*) as count
            FROM EVENT
            WHERE VENUE_ID = %s
              AND EVENT_DATE = %s
              AND EVENT_TIME = %s
              AND STATUS = 'SCHEDULED'
              AND EVENT_ID != %s
        """, (new_venue_id_int, row['EVENT_DATE'], row['EVENT_TIME'], event_id_int))
        
        conflict = cursor.fetchone()
        if conflict and conflict['count'] > 0:
            flash('This venue is already booked for the selected date and time.', 'error')
            return redirect(url_for('organizer_dashboard'))

        # Update the venue
        cursor.close()
        cursor = connection.cursor()
        cursor.execute("UPDATE EVENT SET VENUE_ID = %s WHERE EVENT_ID = %s", (new_venue_id_int, event_id_int))
        connection.commit()
        
        flash('Event venue changed successfully!', 'success')
    except Error as e:
        if connection:
            connection.rollback()
        print(f"Change venue error: {e}")
        flash('Failed to change venue. Please try again.', 'error')
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()

    return redirect(url_for('organizer_dashboard'))


# ============== CANCEL EVENT (ORGANIZER) ==============
@app.route('/event/cancel', methods=['POST'])
def cancel_event():
    """Allow an organizer to cancel one of their events via stored procedure sp_CancelEvent."""
    if 'organizer_id' not in session:
        flash('Please log in to cancel an event.', 'error')
        return redirect(url_for('organizer_portal'))

    org_id = session['organizer_id']
    event_id = request.form.get('event_id')
    if not event_id:
        flash('Missing event information.', 'error')
        return redirect(url_for('organizer_dashboard'))

    try:
        event_id_int = int(event_id)
    except ValueError:
        flash('Invalid event id.', 'error')
        return redirect(url_for('organizer_dashboard'))

    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        if connection is None:
            flash('Database connection failed. Please try again later.', 'error')
            return redirect(url_for('organizer_dashboard'))

        cursor = connection.cursor(dictionary=True)

        # Security check: ensure the event belongs to this organizer
        cursor.execute("SELECT ORGANIZER_ID, EVENT_DATE, EVENT_TIME FROM EVENT WHERE EVENT_ID = %s", (event_id_int,))
        row = cursor.fetchone()
        if not row:
            flash('Event not found.', 'error')
            return redirect(url_for('organizer_dashboard'))

        if int(row['ORGANIZER_ID']) != int(org_id):
            flash('You are not authorized to cancel this event.', 'error')
            return redirect(url_for('organizer_dashboard'))

        # Call stored procedure to cancel the event and related registrations
        cursor.close()
        cursor = connection.cursor()
        try:
            # Some environments behave better using explicit CALL instead of callproc
            cursor.execute("CALL sp_CancelEvent(%s)", (event_id_int,))
            # Consume any possible result sets from the procedure
            try:
                for _ in cursor.fetchall() if cursor.with_rows else []:
                    pass
            except Exception:
                pass
            connection.commit()
            # If this was an AJAX request, return JSON so client JS can remove the element
            if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.is_json:
                return jsonify({'ok': True, 'event_id': event_id_int}), 200
            flash('Event has been cancelled successfully.', 'success')
        except mysql.connector.Error as db_err:
            connection.rollback()
            print(f"Cancel event DB error: {db_err}")
            # Surface helpful message during development
            msg = getattr(db_err, 'msg', str(db_err))
            if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.is_json:
                return jsonify({'ok': False, 'error': msg}), 500
            flash(f'Failed to cancel event: {msg}', 'error')
    except Error as e:
        print(f"Cancel event error: {e}")
        flash('Failed to cancel event. Please try again.', 'error')
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()

    return redirect(url_for('organizer_dashboard'))

# ============== LOGOUT ==============
@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('index'))


if __name__ == '__main__':
    # Test database connection on startup
    db = get_db_connection()
    if db:
        db.close()
    
    # Run Flask development server
    app.run(debug=True, host='0.0.0.0', port=5000)


# ============== DIAGNOSTICS (DEV ONLY) ==============
@app.route('/_db_check')
def _db_check():
    """Quick diagnostic endpoint to verify DB connectivity from the app."""
    info = {
        'host': DB_CONFIG.get('host'),
        'port': DB_CONFIG.get('port', 3306),
        'user': DB_CONFIG.get('user'),
        'database': DB_CONFIG.get('database'),
    }
    try:
        conn = mysql.connector.connect(**DB_CONFIG)
        ok = bool(conn and conn.is_connected())
        if ok:
            conn.close()
            return jsonify({'ok': True, 'info': info}), 200
        return jsonify({'ok': False, 'info': info, 'error': 'Unknown'}), 500
    except Error as e:
        return jsonify({'ok': False, 'info': info, 'error': str(e)}), 500


@app.route('/_debug_events')
def _debug_events():
    """Debug endpoint to see all events and why they may be filtered out."""
    if 'user_id' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    
    user_id = session['user_id']
    
    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        if connection is None:
            return jsonify({'error': 'DB connection failed'}), 500
        
        cursor = connection.cursor(dictionary=True)
        
        # Get ALL events with their details
        cursor.execute("""
            SELECT 
                e.EVENT_ID,
                e.NAME,
                e.STATUS,
                e.EVENT_DATE,
                e.EVENT_TIME,
                e.PRICE,
                e.TOTAL_SLOTS,
                fn_GetAvailableSpots(e.EVENT_ID) AS spots_left
            FROM EVENT e
            ORDER BY e.EVENT_DATE, e.EVENT_TIME
        """)
        all_events = cursor.fetchall() or []
        
        # Get user's registrations
        cursor.execute("""
            SELECT EVENT_ID FROM REGISTRATION WHERE USER_ID = %s
        """, (user_id,))
        my_registrations = [row['EVENT_ID'] for row in cursor.fetchall()]
        
        # Annotate each event with filter reasons
        for event in all_events:
            reasons = []
            if event['STATUS'] and event['STATUS'].strip().upper() != 'SCHEDULED':
                reasons.append(f"STATUS is '{event['STATUS']}' not 'SCHEDULED'")
            if event['EVENT_ID'] in my_registrations:
                reasons.append("Already registered")
            if event.get('spots_left', 0) <= 0:
                reasons.append("No spots left")
            
            event['filtered_out'] = len(reasons) > 0
            event['filter_reasons'] = reasons
            event['is_registered'] = event['EVENT_ID'] in my_registrations
        
        return jsonify({
            'user_id': user_id,
            'total_events': len(all_events),
            'my_registrations': my_registrations,
            'all_events': all_events
        }), 200
        
    except Error as e:
        return jsonify({'error': str(e)}), 500
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()
