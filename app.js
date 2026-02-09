// 하드코딩된 사용자 데이터
const users = [
    { username: 'admin', password: 'admin123' },
    { username: 'user', password: 'user123' }
];

// 로그인 폼 처리
document.getElementById('loginForm').addEventListener('submit', function(e) {
    e.preventDefault();

    const username = document.getElementById('username').value;
    const password = document.getElementById('password').value;
    const errorMessage = document.getElementById('errorMessage');

    // 사용자 인증
    const user = users.find(u => u.username === username && u.password === password);

    if (user) {
        // 로그인 성공
        localStorage.setItem('isLoggedIn', 'true');
        localStorage.setItem('username', username);
        window.location.href = 'dashboard.html';
    } else {
        // 로그인 실패
        errorMessage.textContent = 'Invalid username or password';
        document.getElementById('username').value = '';
        document.getElementById('password').value = '';
    }
});
