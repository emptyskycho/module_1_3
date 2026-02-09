// 로그인 확인
if (!localStorage.getItem('isLoggedIn')) {
    window.location.href = 'index.html';
}

// 사용자 이름 표시
const username = localStorage.getItem('username');
if (username) {
    document.getElementById('currentUser').textContent = `Welcome, ${username}`;
}

// 로그아웃 처리
document.getElementById('logoutBtn').addEventListener('click', function() {
    localStorage.removeItem('isLoggedIn');
    localStorage.removeItem('username');
    window.location.href = 'index.html';
});

// 하드코딩된 모니터링 데이터
let monitoringData = {
    cpu: 45,
    memory: 62,
    disk: 78,
    totalUsers: 1234,
    activeSessions: 89
};

// 실시간 데이터 업데이트 시뮬레이션
function updateMonitoringData() {
    // CPU 사용률 랜덤 변화 (±5%)
    monitoringData.cpu = Math.max(10, Math.min(95, monitoringData.cpu + (Math.random() * 10 - 5)));

    // Memory 사용률 랜덤 변화 (±3%)
    monitoringData.memory = Math.max(30, Math.min(90, monitoringData.memory + (Math.random() * 6 - 3)));

    // Disk 사용률 천천히 증가
    monitoringData.disk = Math.min(95, monitoringData.disk + Math.random() * 0.5);

    // Active Sessions 랜덤 변화
    monitoringData.activeSessions = Math.max(50, Math.min(200, monitoringData.activeSessions + Math.floor(Math.random() * 10 - 5)));

    // UI 업데이트
    updateUI();
}

function updateUI() {
    // CPU 업데이트
    const cpuRounded = Math.round(monitoringData.cpu);
    document.getElementById('cpuUsage').textContent = `${cpuRounded}%`;
    document.getElementById('cpuBar').style.width = `${cpuRounded}%`;
    document.getElementById('cpuPercent').textContent = `${cpuRounded}%`;

    // Memory 업데이트
    const memoryRounded = Math.round(monitoringData.memory);
    document.getElementById('memoryBar').style.width = `${memoryRounded}%`;
    document.getElementById('memoryPercent').textContent = `${memoryRounded}%`;

    // Disk 업데이트
    const diskRounded = Math.round(monitoringData.disk);
    document.getElementById('diskBar').style.width = `${diskRounded}%`;
    document.getElementById('diskPercent').textContent = `${diskRounded}%`;

    // Active Sessions 업데이트
    document.getElementById('activeSessions').textContent = monitoringData.activeSessions;

    // 프로그레스 바 색상 변경 (사용률에 따라)
    updateProgressBarColor('cpuBar', cpuRounded);
    updateProgressBarColor('memoryBar', memoryRounded);
    updateProgressBarColor('diskBar', diskRounded);
}

function updateProgressBarColor(elementId, percentage) {
    const element = document.getElementById(elementId);
    if (percentage < 60) {
        element.style.background = 'linear-gradient(90deg, #27ae60 0%, #2ecc71 100%)';
    } else if (percentage < 80) {
        element.style.background = 'linear-gradient(90deg, #f39c12 0%, #f1c40f 100%)';
    } else {
        element.style.background = 'linear-gradient(90deg, #e74c3c 0%, #c0392b 100%)';
    }
}

// 활동 로그 추가
function addActivityLog() {
    const activities = [
        'User login: user@example.com',
        'Database backup completed',
        'New user registered',
        'API request spike detected',
        'System health check passed',
        'File upload completed',
        'Cache cleared successfully',
        'Security scan completed',
        'Email notification sent',
        'Payment processed'
    ];

    const now = new Date();
    const time = now.toLocaleTimeString('en-US', { hour12: false });
    const activity = activities[Math.floor(Math.random() * activities.length)];

    const activityLog = document.getElementById('activityLog');
    const li = document.createElement('li');
    li.innerHTML = `<span class="time">${time}</span> ${activity}`;

    // 맨 위에 추가
    activityLog.insertBefore(li, activityLog.firstChild);

    // 최대 10개까지만 유지
    if (activityLog.children.length > 10) {
        activityLog.removeChild(activityLog.lastChild);
    }
}

// 초기 UI 업데이트
updateUI();

// 2초마다 모니터링 데이터 업데이트
setInterval(updateMonitoringData, 2000);

// 5초마다 새로운 활동 로그 추가
setInterval(addActivityLog, 5000);

// 하드코딩된 사용자 테이블 데이터
const usersData = [
    { id: '001', username: 'john_doe', email: 'john@example.com', status: 'active', lastLogin: '2026-02-09 10:23' },
    { id: '002', username: 'jane_smith', email: 'jane@example.com', status: 'active', lastLogin: '2026-02-09 09:45' },
    { id: '003', username: 'bob_wilson', email: 'bob@example.com', status: 'inactive', lastLogin: '2026-02-08 18:30' },
    { id: '004', username: 'alice_brown', email: 'alice@example.com', status: 'active', lastLogin: '2026-02-09 08:15' },
    { id: '005', username: 'charlie_davis', email: 'charlie@example.com', status: 'active', lastLogin: '2026-02-09 10:01' }
];

// 사용자 테이블은 이미 HTML에 하드코딩되어 있으므로, 필요시 동적으로 추가 가능
// 예: 새로운 사용자를 주기적으로 테이블에 추가하는 기능 등
