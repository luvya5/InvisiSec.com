from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime, timedelta
from collections import Counter

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///activity.db'
db = SQLAlchemy(app)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True)
    role = db.Column(db.String(50))  # e.g., "Frontend", "Backend"
    risk_score = db.Column(db.Integer, default=0)  # 0..100: risk of user

class File(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(100))
    sensitive = db.Column(db.Boolean, default=False)

class Activity(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    file_id = db.Column(db.Integer, db.ForeignKey('file.id'))
    action_type = db.Column(db.String(50))  # "login", "file_access", "edit"
    timestamp = db.Column(db.DateTime)
    anomaly_score = db.Column(db.Integer)  # 0=normal, 1=mild, 2=abnormal, 3=critical

    user = db.relationship('User')
    file = db.relationship('File')

    def to_dict(self):
        anomaly_labels = ["normal", "mild", "abnormal", "critical"]
        return {
            "id": self.id,
            "username": self.user.username if self.user else None,
            "role": self.user.role if self.user else None,
            "file_id": self.file_id,
            "filename": self.file.filename if self.file else None,
            "sensitive": self.file.sensitive if self.file else None,
            "action_type": self.action_type,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "anomaly_score": self.anomaly_score,
            "anomaly_label": anomaly_labels[self.anomaly_score] if self.anomaly_score is not None else None,
        }

class Justification(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    file_id = db.Column(db.Integer, db.ForeignKey('file.id'))
    action_type = db.Column(db.String(50))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    justification_text = db.Column(db.Text)
    status = db.Column(db.String(20), default="pending")  # pending/approved/rejected

    user = db.relationship('User')
    file = db.relationship('File')

# Alternate to @app.before_first_request for table creation.
with app.app_context():
    db.create_all()

def get_user_file_stats(user_id):
    two_weeks_ago = datetime.utcnow() - timedelta(days=14)
    actions = Activity.query.filter_by(user_id=user_id).filter(Activity.timestamp >= two_weeks_ago).all()
    files = [a.file_id for a in actions if a.file_id is not None]
    most_common = Counter(files).most_common(5)
    usual_file_ids = [f for f, _ in most_common] if most_common else []
    all_file_ids = set(files)
    return {"usual_file_ids": usual_file_ids, "all_file_ids": all_file_ids}

def score_anomaly(user, file, stats):
    file_id = getattr(file, 'id', None)
    if file_id is None:
        return 2  # treat missing file id as abnormal
    if file_id in stats["usual_file_ids"]:
        return 0  # normal
    elif getattr(file, 'sensitive', False):
        return 3  # critical
    elif file_id not in stats["all_file_ids"]:
        return 2  # abnormal
    else:
        return 1  # mild

def update_user_risk_score(user, anomaly_score):
    increment = [0, 5, 10, 20]
    if isinstance(anomaly_score, int) and 0 <= anomaly_score <= 3:
        user.risk_score += increment[anomaly_score]
    user.risk_score = min(user.risk_score, 100)
    db.session.commit()

@app.route('/create_user', methods=['POST'])
def create_user():
    data = request.json
    username = data.get('username')
    role = data.get('role')
    if not username or not role:
        return jsonify({"error": "Username and role required"}), 400
    user = User(username=username, role=role)
    db.session.add(user)
    db.session.commit()
    return jsonify({"message": "User created", "user_id": user.id}), 201

@app.route('/create_file', methods=['POST'])
def create_file():
    data = request.json
    filename = data.get('filename')
    sensitive = data.get('sensitive', False)
    if not filename:
        return jsonify({"error": "Filename required"}), 400
    file = File(filename=filename, sensitive=sensitive)
    db.session.add(file)
    db.session.commit()
    return jsonify({"message": "File created", "file_id": file.id}), 201

@app.route('/log_activity', methods=['POST'])
def log_activity():
    data = request.json
    user_id = data.get('user_id')
    file_id = data.get('file_id')
    action_type = data.get('action_type')
    user = User.query.get(user_id)
    file = File.query.get(file_id)
    if not user or not file or not action_type or file_id is None:
        return jsonify({"error": "User, file or action_type missing"}), 400

    threshold = 75
    if user.risk_score >= threshold:
        return jsonify({
            "error": f"User risk score ({user.risk_score}) exceeds threshold ({threshold}). Admin permission required.",
            "risk_score": user.risk_score,
            "can_submit_justification": True
        }), 403

    stats = get_user_file_stats(user_id)
    anomaly_score = score_anomaly(user, file, stats)
    update_user_risk_score(user, anomaly_score)
    activity = Activity(
        user_id=user_id,
        file_id=file_id,
        action_type=action_type,
        timestamp=datetime.utcnow(),
        anomaly_score=anomaly_score
    )
    db.session.add(activity)
    db.session.commit()
    anomaly_labels = ["normal", "mild", "abnormal", "critical"]
    response = {
        "message": f"Activity logged with anomaly score: {anomaly_score} ({anomaly_labels[anomaly_score]})",
        "anomaly_score": anomaly_score,
        "anomaly_label": anomaly_labels[anomaly_score],
        "risk_score": user.risk_score
    }
    return jsonify(response), 201

@app.route('/submit_justification', methods=['POST'])
def submit_justification():
    data = request.json
    user_id = data.get('user_id')
    file_id = data.get('file_id')
    action_type = data.get('action_type')
    justification_text = data.get('justification_text')
    user = User.query.get(user_id)
    file = File.query.get(file_id)
    if not user or not file or not action_type or not justification_text:
        return jsonify({"error": "Required fields missing"}), 400

    justification = Justification(
        user_id=user_id,
        file_id=file_id,
        action_type=action_type,
        justification_text=justification_text,
        status="pending"
    )
    db.session.add(justification)
    db.session.commit()
    return jsonify({"message": "Justification submitted and pending admin review."}), 201

@app.route('/admin/justifications', methods=['GET'])
def get_justifications():
    justifications = Justification.query.order_by(Justification.timestamp.desc()).all()
    return jsonify([
        {
            "id": j.id,
            "username": j.user.username if j.user else None,
            "filename": j.file.filename if j.file else None,
            "action_type": j.action_type,
            "timestamp": j.timestamp.isoformat(),
            "justification_text": j.justification_text,
            "status": j.status
        }
        for j in justifications
    ])

@app.route('/admin/justifications/<int:justification_id>', methods=['POST'])
def update_justification_status(justification_id):
    data = request.json
    status = data.get('status')  # "approved" or "rejected"
    justification = Justification.query.get(justification_id)
    if not justification or status not in ["approved", "rejected"]:
        return jsonify({"error": "Invalid justification or status"}), 400
    justification.status = status
    db.session.commit()
    return jsonify({"message": f"Justification {status}."})

@app.route('/activities', methods=['GET'])
def get_activities():
    activities = Activity.query.order_by(Activity.timestamp.desc()).all()
    return jsonify([a.to_dict() for a in activities])

@app.route('/user/<int:user_id>', methods=['GET'])
def get_user(user_id):
    user = User.query.get(user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404
    return jsonify({
        "username": user.username,
        "role": user.role,
        "risk_score": user.risk_score
    })

@app.route('/admin/approve_access', methods=['POST'])
def admin_approve_access():
    data = request.json
    user_id = data.get('user_id')
    user = User.query.get(user_id)
    if not user:
        return jsonify({"error": "User not found"}), 404
    user.risk_score = 0
    db.session.commit()
    return jsonify({"message": f"User {user.username} approved and risk score reset."})

if __name__ == '__main__':
    app.run(debug=True)