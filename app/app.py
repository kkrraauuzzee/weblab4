import random
import re
from datetime import datetime

from faker import Faker
from flask import Flask, abort, flash, make_response, redirect, render_template, request, session, url_for
from flask_login import LoginManager, UserMixin, current_user, login_required, login_user, logout_user
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash

fake = Faker('ru_RU')

app = Flask(__name__)
app.config['SECRET_KEY'] = 'lab4-secret-key'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///lab4.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
application = app

db = SQLAlchemy(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Для доступа к запрашиваемой странице необходимо пройти процедуру аутентификации.'
login_manager.login_message_category = 'warning'

images_ids = [
    '7d4e9175-95ea-4c5f-8be5-92a6b708bb3c',
    '2d2ab7df-cdbc-48a8-a936-35bba702def5',
    '6e12f3de-d5fd-4ebb-855b-8cbc485278b7',
    'afc2cfe7-5cac-4b80-9b9a-d5c65ef0c728',
    'cab5b7f2-774e-4884-a200-0c0180fa777f',
]

PHONE_INVALID_DIGITS_COUNT = 'Недопустимый ввод. Неверное количество цифр.'
PHONE_INVALID_SYMBOLS = 'Недопустимый ввод. В номере телефона встречаются недопустимые символы.'


class Role(db.Model):
    __tablename__ = 'roles'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), nullable=False, unique=True)
    description = db.Column(db.Text)

    users = db.relationship('User', back_populates='role')


class User(db.Model, UserMixin):
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    login = db.Column(db.String(80), nullable=False, unique=True)
    password_hash = db.Column(db.String(255), nullable=False)
    last_name = db.Column(db.String(80), nullable=True)
    first_name = db.Column(db.String(80), nullable=False)
    middle_name = db.Column(db.String(80), nullable=True)
    role_id = db.Column(db.Integer, db.ForeignKey('roles.id'), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    role = db.relationship('Role', back_populates='users')

    @property
    def full_name(self):
        parts = [self.last_name, self.first_name, self.middle_name]
        return ' '.join(part for part in parts if part) or self.login

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


def seed_database():
    db.create_all()

    if not Role.query.first():
        roles = [
            Role(name='Администратор', description='Полный доступ к управлению пользователями.'),
            Role(name='Пользователь', description='Обычная учетная запись пользователя.'),
            Role(name='Модератор', description='Проверка и управление пользовательским контентом.'),
        ]
        db.session.add_all(roles)
        db.session.commit()

    if not User.query.filter_by(login='user').first():
        admin_role = Role.query.filter_by(name='Администратор').first()
        user = User(
            login='user',
            last_name='Клевин',
            first_name='Александр',
            middle_name='',
            role=admin_role,
        )
        user.set_password('qwerty')
        db.session.add(user)
        db.session.commit()


with app.app_context():
    seed_database()


def generate_comments(replies=True):
    comments = []
    for _ in range(random.randint(1, 3)):
        comment = {'author': fake.name(), 'text': fake.text()}
        if replies:
            comment['replies'] = generate_comments(replies=False)
        comments.append(comment)
    return comments


def generate_post(i):
    return {
        'title': 'Заголовок поста',
        'text': fake.paragraph(nb_sentences=100),
        'author': fake.name(),
        'date': fake.date_time_between(start_date='-2y', end_date='now'),
        'image_id': f'{images_ids[i]}.jpg',
        'comments': generate_comments(),
    }


def validate_and_format_phone(phone):
    if not re.fullmatch(r'[0-9\s().+\-]*', phone):
        return None, PHONE_INVALID_SYMBOLS

    digits = ''.join(symbol for symbol in phone if symbol.isdigit())
    phone_without_spaces = phone.strip()

    if phone_without_spaces.startswith('+7') or phone_without_spaces.startswith('8'):
        required_digits_count = 11
    else:
        required_digits_count = 10

    if len(digits) != required_digits_count:
        return None, PHONE_INVALID_DIGITS_COUNT

    if required_digits_count == 11:
        digits = digits[1:]

    formatted_phone = f'8-{digits[0:3]}-{digits[3:6]}-{digits[6:8]}-{digits[8:10]}'
    return formatted_phone, None


def validate_login(login):
    if not login:
        return 'Поле не может быть пустым.'
    if len(login) < 5:
        return 'Логин должен иметь длину не менее 5 символов.'
    if not re.fullmatch(r'[A-Za-z0-9]+', login):
        return 'Логин должен состоять только из латинских букв и цифр.'
    return None


def validate_password(password):
    allowed_symbols = r'~!?@#$%^&*_-+()[]{}></\\|"\'.,:;'

    if not password:
        return 'Поле не может быть пустым.'
    if len(password) < 8:
        return 'Пароль должен содержать не менее 8 символов.'
    if len(password) > 128:
        return 'Пароль должен содержать не более 128 символов.'
    if re.search(r'\s', password):
        return 'Пароль не должен содержать пробелов.'
    if not re.search(r'[A-ZА-ЯЁ]', password):
        return 'Пароль должен содержать как минимум одну заглавную букву.'
    if not re.search(r'[a-zа-яё]', password):
        return 'Пароль должен содержать как минимум одну строчную букву.'
    if not re.search(r'\d', password):
        return 'Пароль должен содержать как минимум одну цифру.'
    if re.search(r'[^A-Za-zА-Яа-яЁё0-9' + re.escape(allowed_symbols) + r']', password):
        return 'Пароль содержит недопустимые символы.'
    return None


def validate_user_form(form, check_login=True, check_password=True):
    errors = {}

    login_value = form.get('login', '').strip()
    password = form.get('password', '')
    last_name = form.get('last_name', '').strip()
    first_name = form.get('first_name', '').strip()

    if check_login:
        error = validate_login(login_value)
        if error:
            errors['login'] = error
        elif User.query.filter_by(login=login_value).first():
            errors['login'] = 'Пользователь с таким логином уже существует.'

    if check_password:
        error = validate_password(password)
        if error:
            errors['password'] = error

    if not last_name:
        errors['last_name'] = 'Поле не может быть пустым.'
    if not first_name:
        errors['first_name'] = 'Поле не может быть пустым.'

    return errors


def get_user_form_data(form):
    role_id = form.get('role_id') or None
    if role_id is not None:
        role_id = int(role_id)

    return {
        'login': form.get('login', '').strip(),
        'password': form.get('password', ''),
        'last_name': form.get('last_name', '').strip(),
        'first_name': form.get('first_name', '').strip(),
        'middle_name': form.get('middle_name', '').strip(),
        'role_id': role_id,
    }


posts_list = sorted([generate_post(i) for i in range(5)], key=lambda p: p['date'], reverse=True)


@app.route('/')
def index():
    users = User.query.order_by(User.id).all()
    return render_template('index.html', title='Пользователи', users=users)


@app.route('/users/<int:user_id>')
def user_show(user_id):
    user = User.query.get_or_404(user_id)
    return render_template('user_show.html', title='Просмотр пользователя', user=user)


@app.route('/users/create', methods=['GET', 'POST'])
@login_required
def user_create():
    roles = Role.query.order_by(Role.name).all()
    form_data = {}
    errors = {}

    if request.method == 'POST':
        form_data = get_user_form_data(request.form)
        errors = validate_user_form(request.form, check_login=True, check_password=True)

        if not errors:
            user = User(
                login=form_data['login'],
                last_name=form_data['last_name'],
                first_name=form_data['first_name'],
                middle_name=form_data['middle_name'],
                role_id=form_data['role_id'],
            )
            user.set_password(form_data['password'])
            try:
                db.session.add(user)
                db.session.commit()
                flash('Пользователь успешно создан.', 'success')
                return redirect(url_for('index'))
            except Exception:
                db.session.rollback()
                flash('При создании пользователя произошла ошибка.', 'danger')
        else:
            flash('Проверьте правильность заполнения формы.', 'danger')

    return render_template('user_form.html', title='Создание пользователя', roles=roles, form_data=form_data, errors=errors, is_edit=False)


@app.route('/users/<int:user_id>/edit', methods=['GET', 'POST'])
@login_required
def user_edit(user_id):
    user = User.query.get_or_404(user_id)
    roles = Role.query.order_by(Role.name).all()
    errors = {}

    if request.method == 'POST':
        form_data = get_user_form_data(request.form)
        errors = validate_user_form(request.form, check_login=False, check_password=False)

        if not errors:
            user.last_name = form_data['last_name']
            user.first_name = form_data['first_name']
            user.middle_name = form_data['middle_name']
            user.role_id = form_data['role_id']
            try:
                db.session.commit()
                flash('Данные пользователя успешно обновлены.', 'success')
                return redirect(url_for('index'))
            except Exception:
                db.session.rollback()
                flash('При редактировании пользователя произошла ошибка.', 'danger')
        else:
            flash('Проверьте правильность заполнения формы.', 'danger')
    else:
        form_data = {
            'last_name': user.last_name or '',
            'first_name': user.first_name or '',
            'middle_name': user.middle_name or '',
            'role_id': user.role_id,
        }

    return render_template('user_form.html', title='Редактирование пользователя', roles=roles, form_data=form_data, errors=errors, is_edit=True, user=user)


@app.route('/users/<int:user_id>/delete', methods=['POST'])
@login_required
def user_delete(user_id):
    user = User.query.get_or_404(user_id)

    if current_user.id == user.id:
        flash('Нельзя удалить текущего авторизованного пользователя.', 'danger')
        return redirect(url_for('index'))

    try:
        db.session.delete(user)
        db.session.commit()
        flash('Пользователь успешно удалён.', 'success')
    except Exception:
        db.session.rollback()
        flash('При удалении пользователя произошла ошибка.', 'danger')

    return redirect(url_for('index'))


@app.route('/change-password', methods=['GET', 'POST'])
@login_required
def change_password():
    errors = {}

    if request.method == 'POST':
        old_password = request.form.get('old_password', '')
        new_password = request.form.get('new_password', '')
        repeat_password = request.form.get('repeat_password', '')

        if not current_user.check_password(old_password):
            errors['old_password'] = 'Старый пароль введён неверно.'

        password_error = validate_password(new_password)
        if password_error:
            errors['new_password'] = password_error

        if new_password != repeat_password:
            errors['repeat_password'] = 'Новые пароли не совпадают.'

        if not errors:
            current_user.set_password(new_password)
            try:
                db.session.commit()
                flash('Пароль успешно изменён.', 'success')
                return redirect(url_for('index'))
            except Exception:
                db.session.rollback()
                flash('При изменении пароля произошла ошибка.', 'danger')
        else:
            flash('Проверьте правильность заполнения формы.', 'danger')

    return render_template('change_password.html', title='Изменить пароль', errors=errors)


@app.route('/visits')
def visits():
    if current_user.is_authenticated:
        visitor_key = f'user_{current_user.id}'
        visitor_name = current_user.login
        visitor_type = 'авторизованный пользователь'
    else:
        visitor_key = 'guest'
        visitor_name = 'Гость'
        visitor_type = 'неавторизованный пользователь'

    visits_by_user = session.get('visits_by_user', {})
    visits_by_user[visitor_key] = visits_by_user.get(visitor_key, 0) + 1
    session['visits_by_user'] = visits_by_user
    session.modified = True

    return render_template(
        'visits.html',
        title='Счётчик посещений',
        visits_count=visits_by_user[visitor_key],
        visitor_name=visitor_name,
        visitor_type=visitor_type,
    )


@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))

    login_value = ''

    if request.method == 'POST':
        login_value = request.form.get('login', '')
        password = request.form.get('password', '')
        remember = request.form.get('remember') == 'on'

        user = User.query.filter_by(login=login_value).first()

        if user and user.check_password(password):
            login_user(user, remember=remember)
            flash('Вы успешно вошли в систему.', 'success')

            next_page = request.args.get('next')
            if next_page:
                return redirect(next_page)
            return redirect(url_for('index'))

        flash('Неверно введён логин или пароль.', 'danger')

    return render_template('login.html', title='Вход', login_value=login_value)


@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('Вы вышли из системы.', 'info')
    return redirect(url_for('index'))


@app.route('/secret')
@login_required
def secret():
    return render_template('secret.html', title='Секретная страница')


@app.route('/request/args')
def request_args():
    return render_template(
        'request_data.html',
        title='Параметры URL',
        heading='Параметры URL',
        description='На странице отображаются параметры, переданные в адресной строке после знака вопроса.',
        data=list(request.args.items(multi=True)),
        empty_message='Параметры URL не переданы. Для проверки добавьте их в адресную строку, например: ?name=Alex&group=241-3211.',
        example_url=url_for('request_args', name='Alex', group='241-3211', lab='2'),
        example_text='/request/args?name=Alex&group=241-3211&lab=2',
    )


@app.route('/request/headers')
def request_headers():
    return render_template(
        'request_data.html',
        title='Заголовки запроса',
        heading='Заголовки запроса',
        description='На странице отображаются HTTP-заголовки текущего запроса.',
        data=list(request.headers.items()),
        empty_message='Заголовки запроса отсутствуют.',
    )


@app.route('/request/cookies')
def request_cookies():
    return render_template(
        'request_data.html',
        title='Cookie',
        heading='Cookie',
        description='На странице отображаются cookie, переданные браузером в текущем запросе.',
        data=list(request.cookies.items()),
        empty_message='Cookie не найдены. Можно установить тестовые cookie для проверки.',
        show_cookie_button=True,
    )


@app.route('/request/cookies/set')
def set_demo_cookies():
    response = make_response(redirect(url_for('request_cookies')))
    response.set_cookie('student', 'Klevin_Alexandr')
    response.set_cookie('group', '241-3211')
    return response


@app.route('/request/form', methods=['GET', 'POST'])
def request_form():
    form_data = list(request.form.items(multi=True)) if request.method == 'POST' else []
    return render_template(
        'login_form.html',
        title='Форма авторизации',
        form_data=form_data,
        was_submitted=request.method == 'POST',
    )


@app.route('/phone', methods=['GET', 'POST'])
def phone():
    phone_value = ''
    formatted_phone = None
    error = None

    if request.method == 'POST':
        phone_value = request.form.get('phone', '')
        formatted_phone, error = validate_and_format_phone(phone_value)

    return render_template(
        'phone.html',
        title='Проверка телефона',
        phone=phone_value,
        formatted_phone=formatted_phone,
        error=error,
    )


@app.route('/posts')
def posts():
    return render_template('posts.html', title='Посты', posts=posts_list)


@app.route('/posts/<int:index>')
def post(index):
    if index < 0 or index >= len(posts_list):
        abort(404)
    p = posts_list[index]
    return render_template('post.html', title=p['title'], post=p)


@app.route('/about')
def about():
    return render_template('about.html', title='Об авторе')


if __name__ == '__main__':
    app.run(debug=True)
