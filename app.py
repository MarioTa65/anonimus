
# app.py
# Aplicación Flask: Mis Ingresos
# Cada usuario ve solo su información; admins/superadmin pueden gestionar todo.

from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
from functools import wraps
import os

app = Flask(__name__)
app.secret_key = "clave_secreta_segura"  # usa una variable de entorno en producción

# Seguridad de sesión (recomendado)
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
# Si usas HTTPS en producción:
# app.config['SESSION_COOKIE_SECURE'] = True

# Configuración MySQL Clever Cloud
app.config['SQLALCHEMY_DATABASE_URI'] = (
    "mysql+pymysql://ucj02jbln388zdap:hIZPDNyrvq5mXbMVYdlF@"
    "bzwfwzprbiftgoidchvb-mysql.services.clever-cloud.com:3306/"
    "bzwfwzprbiftgoidchvb"
)
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

# ------------------ MODELOS ------------------
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    nombre = db.Column(db.String(100))
    apellido = db.Column(db.String(100))
    username = db.Column(db.String(100), unique=True)
    email = db.Column(db.String(120))
    password = db.Column(db.String(255))
    role = db.Column(db.String(20), nullable=False, default='user')  # 'user', 'admin', 'superadmin'

class Ingreso(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    tipo = db.Column(db.String(50))  # nomina / otros
    descripcion = db.Column(db.String(255))
    valor = db.Column(db.Float)
    fecha = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))

class Egreso(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    detalle = db.Column(db.String(255))
    valor_total = db.Column(db.Float)
    saldo = db.Column(db.Float)
    fecha = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))

class Pago(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    valor = db.Column(db.Float)
    fecha = db.Column(db.DateTime, default=datetime.utcnow)
    egreso_id = db.Column(db.Integer, db.ForeignKey('egreso.id'))
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))

# ------------------ DECORADORES DE AUTORIZACIÓN ------------------
def is_authenticated():
    return 'user_id' in session

def has_role(*roles):
    return session.get('role') in roles

def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not is_authenticated():
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return wrapper

def require_role(*roles):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if not is_authenticated():
                return redirect(url_for('login'))
            if not has_role(*roles):
                abort(403)  # Prohibido
            return f(*args, **kwargs)
        return wrapper
    return decorator

def admin_required(f):
    return require_role('admin', 'superadmin')(f)

def superadmin_required(f):
    return require_role('superadmin')(f)

def owner_or_admin(resource_user_id_getter):
    """
    Permite acceso si:
    - El usuario actual es el dueño del recurso (user_id coincide), o
    - Tiene rol admin/superadmin.
    """
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if not is_authenticated():
                return redirect(url_for('login'))
            try:
                owner_id = resource_user_id_getter(*args, **kwargs)
            except Exception:
                abort(404)
            if owner_id != session.get('user_id') and not has_role('admin', 'superadmin'):
                abort(403)
            return f(*args, **kwargs)
        return wrapper
    return decorator

# Inyecta datos útiles en plantillas
@app.context_processor
def inject_auth():
    return {
        'session_role': session.get('role'),
        'current_user_id': session.get('user_id'),
        'has_role': has_role,
        'is_authenticated': is_authenticated()
    }

# ------------------ RUTAS ------------------
@app.route('/', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        raw_password = request.form['password']
        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password, raw_password):
            session['user_id'] = user.id
            session['role'] = user.role  # Guardar rol para proteger rutas admin/superadmin
            return redirect(url_for('index'))
        flash("Credenciales incorrectas")
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        if not request.form.get('username') or not request.form.get('password'):
            flash("Username y contraseña son obligatorios")
            return redirect(url_for('register'))
        hashed = generate_password_hash(request.form['password'])
        user = User(
            nombre=request.form.get('nombre', ''),
            apellido=request.form.get('apellido', ''),
            username=request.form['username'],
            email=request.form.get('email', ''),
            password=hashed,
            role='user'  # por defecto usuario normal
        )
        db.session.add(user)
        db.session.commit()
        flash("Registro exitoso, ya puedes iniciar sesión")
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/index', methods=['GET', 'POST'])
@login_required
def index():
    if request.method == 'POST':
        try:
            tipo = request.form['tipo']
            desc = request.form.get('descripcion', '')
            valor = float(request.form['valor'])
            if valor <= 0:
                flash("El valor debe ser positivo")
                return redirect(url_for('index'))
        except Exception:
            flash("Datos inválidos")
            return redirect(url_for('index'))

        ingreso = Ingreso(
            tipo=tipo,
            descripcion=desc if tipo == 'otros' else 'Nómina',
            valor=valor,
            user_id=session['user_id']
        )
        db.session.add(ingreso)
        db.session.commit()

    return render_template('index.html')

@app.route('/egresos', methods=['GET', 'POST'])
@login_required
def egresos():
    if request.method == 'POST':
        try:
            valor = float(request.form['valor'])
            if valor <= 0:
                flash("El valor debe ser positivo")
                return redirect(url_for('egresos'))
        except Exception:
            flash("Datos inválidos")
            return redirect(url_for('egresos'))

        eg = Egreso(
            detalle=request.form['detalle'],
            valor_total=valor,
            saldo=valor,
            user_id=session['user_id']
        )
        db.session.add(eg)
        db.session.commit()

    egresos = Egreso.query.filter_by(user_id=session['user_id']).all()
    return render_template('egresos.html', egresos=egresos)

# FIX: ruta correcta y verificación de autenticación/propiedad
@app.route('/pago/<int:egreso_id>', methods=['POST'])
@login_required
@owner_or_admin(lambda egreso_id: Egreso.query.get_or_404(egreso_id).user_id)
def pago(egreso_id):
    egreso = Egreso.query.get_or_404(egreso_id)
    try:
        valor = float(request.form['valor'])
        if valor <= 0:
            flash("El valor debe ser positivo")
            return redirect(url_for('egresos'))
    except Exception:
        flash("Datos inválidos")
        return redirect(url_for('egresos'))

    if valor <= egreso.saldo:
        egreso.saldo -= valor
        p = Pago(valor=valor, egreso_id=egreso.id, user_id=session['user_id'])
        db.session.add(p)
        db.session.commit()
        flash("Pago registrado")
    else:
        flash("El valor del pago supera el saldo pendiente")

    return redirect(url_for('egresos'))

@app.route('/historial')
@login_required
def historial():
    ingresos = Ingreso.query.filter_by(user_id=session['user_id']).all()
    egresos = Egreso.query.filter_by(user_id=session['user_id']).all()
    pagos = Pago.query.filter_by(user_id=session['user_id']).all()
    return render_template('historial.html', ingresos=ingresos, egresos=egresos, pagos=pagos)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

# ------------------ RUTAS DE EDICIÓN/ELIMINACIÓN (dueño o admin) ------------------
# Ingresos
@app.route('/ingresos/<int:ingreso_id>/edit', methods=['GET', 'POST'])
@login_required
@owner_or_admin(lambda ingreso_id: Ingreso.query.get_or_404(ingreso_id).user_id)
def edit_ingreso(ingreso_id):
    ing = Ingreso.query.get_or_404(ingreso_id)
    if request.method == 'POST':
        try:
            ing.tipo = request.form['tipo']
            ing.descripcion = request.form.get('descripcion', ing.descripcion)
            ing.valor = float(request.form['valor'])
            if ing.valor <= 0:
                flash("El valor debe ser positivo")
                return redirect(url_for('edit_ingreso', ingreso_id=ingreso_id))
            # Permitir a admin/superadmin cambiar fecha
            if has_role('admin', 'superadmin') and request.form.get('fecha'):
                try:
                    ing.fecha = datetime.fromisoformat(request.form['fecha'])
                except Exception:
                    flash("Fecha inválida. Usa formato ISO (YYYY-MM-DD HH:MM:SS)")
        except Exception:
            flash("Datos inválidos")
            return redirect(url_for('edit_ingreso', ingreso_id=ingreso_id))
        db.session.commit()
        flash("Ingreso actualizado")
        return redirect(url_for('historial'))
    return render_template('ingreso_edit.html', ingreso=ing)

@app.route('/ingresos/<int:ingreso_id>/delete', methods=['POST'])
@login_required
@owner_or_admin(lambda ingreso_id: Ingreso.query.get_or_404(ingreso_id).user_id)
def delete_ingreso(ingreso_id):
    ing = Ingreso.query.get_or_404(ingreso_id)
    db.session.delete(ing)
    db.session.commit()
    flash("Ingreso eliminado")
    return redirect(url_for('historial'))

# Egresos
@app.route('/egresos/<int:egreso_id>/edit', methods=['GET', 'POST'])
@login_required
@owner_or_admin(lambda egreso_id: Egreso.query.get_or_404(egreso_id).user_id)
def edit_egreso(egreso_id):
    eg = Egreso.query.get_or_404(egreso_id)
    if request.method == 'POST':
        try:
            eg.detalle = request.form.get('detalle', eg.detalle)
            nuevo_total = float(request.form['valor_total'])
            if nuevo_total <= 0:
                flash("El valor total debe ser positivo")
                return redirect(url_for('edit_egreso', egreso_id=egreso_id))
            # Ajustar saldo relativo al nuevo total manteniendo pagos ya realizados
            total_pagado = sum(p.valor for p in Pago.query.filter_by(egreso_id=eg.id).all())
            eg.valor_total = nuevo_total
            eg.saldo = max(nuevo_total - total_pagado, 0.0)
            # Permitir a admin/superadmin cambiar fecha
            if has_role('admin', 'superadmin') and request.form.get('fecha'):
                try:
                    eg.fecha = datetime.fromisoformat(request.form['fecha'])
                except Exception:
                    flash("Fecha inválida. Usa formato ISO (YYYY-MM-DD HH:MM:SS)")
        except Exception:
            flash("Datos inválidos")
            return redirect(url_for('edit_egreso', egreso_id=egreso_id))
        db.session.commit()
        flash("Egreso actualizado")
        return redirect(url_for('egresos'))
    return render_template('egreso_edit.html', egreso=eg)

@app.route('/egresos/<int:egreso_id>/delete', methods=['POST'])
@login_required
@owner_or_admin(lambda egreso_id: Egreso.query.get_or_404(egreso_id).user_id)
def delete_egreso(egreso_id):
    eg = Egreso.query.get_or_404(egreso_id)
    # Borrar pagos asociados
    Pago.query.filter_by(egreso_id=eg.id).delete()
    db.session.delete(eg)
    db.session.commit()
    flash("Egreso eliminado")
    return redirect(url_for('egresos'))

# Pagos
@app.route('/pagos/<int:pago_id>/edit', methods=['GET', 'POST'])
@login_required
@owner_or_admin(lambda pago_id: Pago.query.get_or_404(pago_id).user_id)
def edit_pago(pago_id):
    p = Pago.query.get_or_404(pago_id)
    eg = Egreso.query.get_or_404(p.egreso_id)
    if request.method == 'POST':
        try:
            nuevo_valor = float(request.form['valor'])
            if nuevo_valor <= 0:
                flash("El valor del pago debe ser positivo")
                return redirect(url_for('edit_pago', pago_id=pago_id))
            # Ajustar saldo del egreso por la diferencia
            diferencia = nuevo_valor - p.valor
            # Si la diferencia aumenta el pago, reducimos saldo; si disminuye, aumentamos saldo
            if diferencia > 0 and diferencia > eg.saldo:
                flash("El aumento del pago excede el saldo disponible")
                return redirect(url_for('edit_pago', pago_id=pago_id))
            eg.saldo = max(eg.saldo - diferencia, 0.0)
            p.valor = nuevo_valor
            # Permitir a admin/superadmin cambiar fecha
            if has_role('admin', 'superadmin') and request.form.get('fecha'):
                try:
                    p.fecha = datetime.fromisoformat(request.form['fecha'])
                except Exception:
                    flash("Fecha inválida. Usa formato ISO (YYYY-MM-DD HH:MM:SS)")
        except Exception:
            flash("Datos inválidos")
            return redirect(url_for('edit_pago', pago_id=pago_id))
        db.session.commit()
        flash("Pago actualizado")
        return redirect(url_for('historial'))
    return render_template('pago_edit.html', pago=p, egreso=eg)

@app.route('/pagos/<int:pago_id>/delete', methods=['POST'])
@login_required
@owner_or_admin(lambda pago_id: Pago.query.get_or_404(pago_id).user_id)
def delete_pago(pago_id):
    p = Pago.query.get_or_404(pago_id)
    eg = Egreso.query.get_or_404(p.egreso_id)
    # Reintegrar el valor del pago al saldo del egreso
    eg.saldo += p.valor
    db.session.delete(p)
    db.session.commit()
    flash("Pago eliminado")
    return redirect(url_for('historial'))

# ------------------ RUTAS DE ADMINISTRACIÓN ------------------
@app.route('/admin')
@admin_required
def admin_home():
    return render_template(
        'admin/home.html',
        users_count=User.query.count(),
        ingresos_count=Ingreso.query.count(),
        egresos_count=Egreso.query.count(),
        pagos_count=Pago.query.count()
    )

@app.route('/admin/users')
@admin_required
def admin_users():
    users = User.query.all()
    return render_template('admin/users.html', users=users)

@app.route('/admin/users/<int:user_id>/make-admin', methods=['POST'])
@superadmin_required
def admin_make_admin(user_id):
    u = User.query.get_or_404(user_id)
    u.role = 'admin'
    db.session.commit()
    flash(f"Usuario {u.username} ahora es admin")
    return redirect(url_for('admin_users'))

@app.route('/admin/users/<int:user_id>/make-user', methods=['POST'])
@superadmin_required
def admin_make_user(user_id):
    u = User.query.get_or_404(user_id)
    u.role = 'user'
    db.session.commit()
    flash(f"Usuario {u.username} ahora es user")
    return redirect(url_for('admin_users'))

@app.route('/admin/users/<int:user_id>/make-superadmin', methods=['POST'])
@superadmin_required
def admin_make_superadmin(user_id):
    u = User.query.get_or_404(user_id)
    u.role = 'superadmin'
    db.session.commit()
    flash(f"Usuario {u.username} ahora es superadmin")
    return redirect(url_for('admin_users'))

@app.route('/admin/users/<int:user_id>/reset-password', methods=['POST'])
@superadmin_required
def admin_reset_password(user_id):
    new_pass = request.form.get('new_password', '')
    if len(new_pass) < 8:
        flash("La nueva contraseña debe tener al menos 8 caracteres")
        return redirect(url_for('admin_users'))
    u = User.query.get_or_404(user_id)
    u.password = generate_password_hash(new_pass)
    db.session.commit()
    flash(f"Contraseña de {u.username} actualizada")
    return redirect(url_for('admin_users'))

@app.route('/admin/users/<int:user_id>/delete', methods=['POST'])
@superadmin_required
def admin_delete_user(user_id):
    u = User.query.get_or_404(user_id)
    # Eliminar datos asociados
    Ingreso.query.filter_by(user_id=u.id).delete()
    Pago.query.filter_by(user_id=u.id).delete()
    Egreso.query.filter_by(user_id=u.id).delete()
    db.session.delete(u)
    db.session.commit()
    flash(f"Usuario {u.username} eliminado")
    return redirect(url_for('admin_users'))

# Listados globales
@app.route('/admin/ingresos')
@admin_required
def admin_ingresos_list():
    user_id = request.args.get('user_id', type=int)
    ingresos = Ingreso.query.filter_by(user_id=user_id).all() if user_id else Ingreso.query.all()
    return render_template('admin/ingresos_list.html', ingresos=ingresos)

@app.route('/admin/ingresos/<int:ingreso_id>/delete', methods=['POST'])
@admin_required
def admin_ingreso_delete(ingreso_id):
    ing = Ingreso.query.get_or_404(ingreso_id)
    db.session.delete(ing)
    db.session.commit()
    flash("Ingreso eliminado")
    return redirect(url_for('admin_ingresos_list'))

@app.route('/admin/egresos')
@admin_required
def admin_egresos_list():
    user_id = request.args.get('user_id', type=int)
    egresos = Egreso.query.filter_by(user_id=user_id).all() if user_id else Egreso.query.all()
    return render_template('admin/egresos_list.html', egresos=egresos)

@app.route('/admin/egresos/<int:egreso_id>/delete', methods=['POST'])
@admin_required
def admin_egreso_delete(egreso_id):
    eg = Egreso.query.get_or_404(egreso_id)
    Pago.query.filter_by(egreso_id=eg.id).delete()
    db.session.delete(eg)
    db.session.commit()
    flash("Egreso eliminado")
    return redirect(url_for('admin_egresos_list'))

@app.route('/admin/pagos')
@admin_required
def admin_pagos_list():
    user_id = request.args.get('user_id', type=int)
    pagos = Pago.query.filter_by(user_id=user_id).all() if user_id else Pago.query.all()
    return render_template('admin/pagos_list.html', pagos=pagos)

@app.route('/admin/pagos/<int:pago_id>/delete', methods=['POST'])
@admin_required
def admin_pago_delete(pago_id):
    p = Pago.query.get_or_404(pago_id)
    db.session.delete(p)
    db.session.commit()
    flash("Pago eliminado")
    return redirect(url_for('admin_pagos_list'))

# ------------------ ERRORES ------------------
@app.errorhandler(403)
def forbidden(e):
    return render_template('errors/403.html'), 403

@app.errorhandler(404)
def not_found(e):
    return render_template('errors/404.html'), 404

# ------------------ COMANDO CLI PARA CREAR SUPERADMIN ------------------
@app.cli.command('create-superadmin')
def create_superadmin():
    """
    Crea un usuario superadmin usando variables de entorno o input interactivo.
    Ejemplo:
        SEED_ADMIN_USERNAME=admin SEED_ADMIN_PASSWORD=UnaContraseñaSegura flask --app app.py create-superadmin
    """
    username = os.getenv('SEED_ADMIN_USERNAME') or input('Username superadmin: ').strip()
    password = os.getenv('SEED_ADMIN_PASSWORD') or input('Contraseña: ').strip()
    nombre = os.getenv('SEED_ADMIN_NOMBRE') or 'Super'
    apellido = os.getenv('SEED_ADMIN_APELLIDO') or 'Admin'
    email = os.getenv('SEED_ADMIN_EMAIL') or 'admin@example.com'

    with app.app_context():
        exists = User.query.filter_by(username=username).first()
        if exists:
            print(f'Ya existe un usuario con username: {username} (rol: {exists.role})')
            return
        u = User(
            nombre=nombre,
            apellido=apellido,
            username=username,
            email=email,
            password=generate_password_hash(password),
            role='superadmin'
        )
        db.session.add(u)
        db.session.commit()
        print(f'Superadmin creado: {username}')
        print('✅ Recuerda cambiar la contraseña y el email por valores reales.')

if __name__ == '__main__':
    app.run(debug=True)
