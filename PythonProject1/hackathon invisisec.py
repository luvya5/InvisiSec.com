from flask_cors import CORS
CORS(app)

from collections import Counter
from datetime import datetime, timedelta

from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy

# --- App Initialization and Configuration ---
app = Flask(__name__)
# Configure the SQLite database. The database file will be named 'activity.db'.
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///activity.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False  # Optional: silence a deprecation warning
db = SQLAlchemy(app)


# --- Database Models ---

class User(db.Model):
    """Represents a user in the system."""
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    role = db.Column(db.String(50))  # e.g., "Frontend", "Backend"


class File(db.Model):
    """Represents a file that can be accessed."""
    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(100), nullable=False)
    sensitive = db.Column(db.Boolean, default=False)


class Activity(db.Model):
    """Logs user activities and associated anomaly scores."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    file_id = db.Column(db.Integer, db.ForeignKey('file.id'), nullable=False)
    action_type = db.Column(db.String(50))  # "login", "file_access", "edit"
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    anomaly_score = db.Column(db.Integer)  # 0=normal, 1=mild, 2=abnormal, 3=critical

    # Relationships to easily access related User and File objects
    user = db.relationship('User')
    file = db.relationship('File')

    def to_dict(self):
        """Serializes the Activity object to a dictionary for JSON responses."""
        return {
            "id": self.id,
            "username": self.user.username if self.user else None,
            "role": self.user.role if self.user else None,
            "file_id": self.file_id,
            "filename": self.file.filename if self.file else None,
            "sensitive": self.file.sensitive if self.file else None,
            "action_type": self.action_type,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "anomaly_score": self.anomaly_score
        }


# --- Database Initialization ---

# @app.before_first_request is deprecated.
# The recommended way to initialize the database is with a custom CLI command.
# In your terminal, run 'flask init-db' once before running the app.
@app.cli.command("init-db")
def init_db_command():
    """Creates all database tables."""
    db.create_all()
    print("Initialized the database.")


# --- Anomaly Detection Logic ---

def get_user_file_stats(user_id):
    """
    Analyzes a user's activity over the last 14 days to establish a baseline.
    Returns the top 5 most frequently accessed files and a set of all files accessed.
    """
    two_weeks_ago = datetime.utcnow() - timedelta(days=14)
    # Optimized query to filter out activities without a file_id directly
    actions = Activity.query.filter(
        Activity.user_id == user_id,
        Activity.timestamp >= two_weeks_ago,
        Activity.file_id.isnot(None)
    ).all()

    files = [a.file_id for a in actions]
    if not files:
        return {"usual_file_ids": [], "all_file_ids": set()}

    most_common = Counter(files).most_common(5)
    usual_file_ids = [f for f, _ in most_common]
    all_file_ids = set(files)
    return {"usual_file_ids": usual_file_ids, "all_file_ids": all_file_ids}


def score_anomaly(user, file, stats):
    """
    Scores the anomaly level of a file access event based on user history.
    - 0 (Normal): File is frequently accessed by the user.
    - 1 (Mild): File has been accessed before, but not frequently.
    - 2 (Abnormal): User has never accessed this file before.
    - 3 (Critical): User is accessing a sensitive file they don't usually access.
    """
    if file.id in stats["usual_file_ids"]:
        return 0  # normal
    elif file.sensitive:
        return 3  # critical
    elif file.id not in stats["all_file_ids"]:
        return 2  # abnormal
    else:
        return 1  # mild


# --- API Endpoints ---

@app.route('/create_user', methods=['POST'])
def create_user():
    """Creates a new user."""
    data = request.json
    username = data.get('username')
    role = data.get('role')
    if not username or not role:
        return jsonify({"error": "Username and role are required"}), 400
    if User.query.filter_by(username=username).first():
        return jsonify({"error": "Username already exists"}), 409

    user = User(username=username, role=role)
    db.session.add(user)
    db.session.commit()
    return jsonify({"message": "User created", "user_id": user.id}), 201


@app.route('/create_file', methods=['POST'])
def create_file():
    """Creates a new file record."""
    data = request.json
    filename = data.get('filename')
    sensitive = data.get('sensitive', False)
    if not filename:
        return jsonify({"error": "Filename is required"}), 400

    file = File(filename=filename, sensitive=sensitive)
    db.session.add(file)
    db.session.commit()
    return jsonify({"message": "File created", "file_id": file.id}), 201


@app.route('/log_activity', methods=['POST'])
def log_activity():
    """Logs a new user activity and calculates its anomaly score."""
    data = request.json
    user_id = data.get('user_id')
    file_id = data.get('file_id')
    action_type = data.get('action_type')

    # Input validation for presence of required fields
    if not all([user_id, file_id, action_type]):
        return jsonify({"error": "user_id, file_id, and action_type are required"}), 400

    user = User.query.get(user_id)
    file = File.query.get(file_id)

    # Input validation for existence of user and file
    if not user or not file:
        return jsonify({"error": "User or File not found"}), 404

    stats = get_user_file_stats(user_id)
    anomaly_score = score_anomaly(user, file, stats)

    activity = Activity(
        user_id=user_id,
        file_id=file_id,
        action_type=action_type,
        anomaly_score=anomaly_score
    )
    db.session.add(activity)
    db.session.commit()

    levels = ["normal", "mild", "abnormal", "critical"]
    response = {
        "message": f"Activity logged with anomaly score: {anomaly_score} ({levels[anomaly_score]})",
        "activity_id": activity.id,
        "anomaly_score": anomaly_score,
        "level": levels[anomaly_score]
    }
    return jsonify(response), 201


@app.route('/activities', methods=['GET'])
def get_activities():
    """Retrieves all logged activities, most recent first."""
    activities = Activity.query.order_by(Activity.timestamp.desc()).all()
    return jsonify([a.to_dict() for a in activities])


# --- App Execution ---

if __name__ == '__main__':
    app.run(debug=True)
