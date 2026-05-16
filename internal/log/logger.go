package log

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// 控制台颜色代码
const (
	colorReset   = "\033[0m"
	colorRed     = "\033[31m"
	colorGreen   = "\033[32m"
	colorYellow  = "\033[33m"
	colorBlue    = "\033[34m"
	colorMagenta = "\033[35m"
	colorCyan    = "\033[36m"
	colorGray    = "\033[37m"

	colorBgRed    = "\033[41m"
	colorBgYellow = "\033[43m"
	colorBgCyan   = "\033[46m"

	bold = "\033[1m"
)

// levelColors 各日志级别的颜色映射
var levelColors = map[Level]struct {
	label string
	color string
}{
	DEBUG: {"DEBUG", colorGray},
	INFO:  {"INFO", colorGreen + bold},
	WARN:  {"WARN", colorYellow + bold},
	ERROR: {"ERROR", colorRed + bold},
	FATAL: {"FATAL", colorBgRed + bold},
}

// supportsColor 判断是否支持颜色输出
func supportsColor() bool {
	// Windows: 从 Windows 10 开始支持 ANSI 颜色
	// 我们在 Windows 上通过启用虚拟终端处理来支持
	if runtime.GOOS == "windows" {
		// 检查环境变量，常见的终端模拟器都支持
		term := os.Getenv("TERM")
		if strings.Contains(term, "color") || strings.Contains(term, "xterm") {
			return true
		}
		// Windows Terminal / VS Code terminal 都支持
		return true
	}
	// Unix 系统通常支持
	return true
}

var colorEnabled = supportsColor()

// SetColorEnabled 设置是否启用颜色（用于测试或特殊场景）
func SetColorEnabled(enabled bool) {
	colorEnabled = enabled
}

type Level int

const (
	DEBUG Level = iota
	INFO
	WARN
	ERROR
	FATAL
)

func (l Level) String() string {
	switch l {
	case DEBUG:
		return "DEBUG"
	case INFO:
		return "INFO"
	case WARN:
		return "WARN"
	case ERROR:
		return "ERROR"
	case FATAL:
		return "FATAL"
	}
	return "UNKNOWN"
}

type Logger struct {
	mu         sync.RWMutex
	level      Level
	console    bool
	file       *os.File
	writer     io.Writer
	dir        string
	maxSize    int64
	maxBackups int
	maxAge     int
}

var defaultLogger *Logger

// Init 初始化日志系统
func Init(level string, filePath string, maxSizeMB int, maxBackups int, maxAgeDays int, console bool) error {
	l := &Logger{
		console:    console,
		maxSize:    int64(maxSizeMB) * 1024 * 1024,
		maxBackups: maxBackups,
		maxAge:     maxAgeDays,
	}

	switch level {
	case "debug":
		l.level = DEBUG
	case "info":
		l.level = INFO
	case "warn":
		l.level = WARN
	case "error":
		l.level = ERROR
	default:
		l.level = INFO
	}

	// 创建日志目录
	if filePath != "" {
		l.dir = filepath.Dir(filePath)
		if err := os.MkdirAll(l.dir, 0755); err != nil {
			return fmt.Errorf("创建日志目录失败: %w", err)
		}

		f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			return fmt.Errorf("打开日志文件失败: %w", err)
		}
		l.file = f

		if console {
			l.writer = io.MultiWriter(os.Stdout, f)
		} else {
			l.writer = f
		}
	} else {
		l.writer = os.Stdout
	}

	defaultLogger = l
	return nil
}

// coloredFormat 生成带颜色的日志行（仅控制台）和纯文本行（文件）
func (l *Logger) coloredFormat(level Level, msg string) (coloredLine, plainLine string) {
	now := time.Now().Format("2006-01-02 15:04:05.000")
	levelInfo := levelColors[level]

	// 纯文本行（写入文件）
	plainLine = fmt.Sprintf("[%s] [%s] %s\n", now, levelInfo.label, msg)

	// 带颜色的行（控制台）
	coloredLine = fmt.Sprintf("%s[%s]%s %s[%s]%s %s%s%s\n",
		colorCyan, now, colorReset,
		levelInfo.color, levelInfo.label, colorReset,
		bold, msg, colorReset)

	return coloredLine, plainLine
}

func (l *Logger) log(level Level, format string, args ...interface{}) {
	if level < l.level {
		return
	}

	msg := fmt.Sprintf(format, args...)
	coloredLine, plainLine := l.coloredFormat(level, msg)

	l.mu.RLock()
	w := l.writer
	hasConsole := l.console
	l.mu.RUnlock()

	if w != nil {
		// 如果启用了控制台输出且有文件，需要分别处理
		if hasConsole && l.file != nil {
			// 控制台输出带颜色的行
			if colorEnabled {
				fmt.Fprint(os.Stdout, coloredLine)
			} else {
				fmt.Fprint(os.Stdout, plainLine)
			}
			// 文件输出纯文本行
			fmt.Fprint(l.file, plainLine)
		} else if hasConsole {
			// 仅控制台
			if colorEnabled {
				fmt.Fprint(os.Stdout, coloredLine)
			} else {
				fmt.Fprint(os.Stdout, plainLine)
			}
		} else {
			// 仅文件或自定义 writer
			fmt.Fprint(w, plainLine)
		}
	}

	if level == FATAL {
		os.Exit(1)
	}

	// 检查日志文件大小并轮转
	if l.file != nil {
		l.checkRotate()
	}
}

func (l *Logger) checkRotate() {
	l.mu.RLock()
	file := l.file
	l.mu.RUnlock()

	if file == nil {
		return
	}

	stat, err := file.Stat()
	if err != nil {
		return
	}

	if stat.Size() >= l.maxSize {
		l.mu.Lock()
		defer l.mu.Unlock()

		// 关闭当前文件
		l.file.Close()

		// 重命名当前日志文件
		oldPath := file.Name()
		timestamp := time.Now().Format("20060102_150405")
		newPath := oldPath + "." + timestamp
		os.Rename(oldPath, newPath)

		// 打开新文件
		f, err := os.OpenFile(oldPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			fmt.Fprintf(os.Stderr, "轮转日志文件失败: %v\n", err)
			return
		}
		l.file = f
		if l.console {
			l.writer = io.MultiWriter(os.Stdout, f)
		} else {
			l.writer = f
		}

		// 清理旧日志
		l.cleanOldLogs()
	}
}

func (l *Logger) cleanOldLogs() {
	if l.dir == "" {
		return
	}

	pattern := filepath.Join(l.dir, "*.log.*")
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return
	}

	// 按修改时间排序
	type logFile struct {
		path    string
		modTime time.Time
	}
	var files []logFile
	for _, match := range matches {
		info, err := os.Stat(match)
		if err != nil {
			continue
		}
		files = append(files, logFile{path: match, modTime: info.ModTime()})
	}

	// 按时间排序（最新的在前）
	for i := 0; i < len(files); i++ {
		for j := i + 1; j < len(files); j++ {
			if files[j].modTime.After(files[i].modTime) {
				files[i], files[j] = files[j], files[i]
			}
		}
	}

	// 保留最近的 N 个
	if len(files) > l.maxBackups {
		for _, f := range files[l.maxBackups:] {
			os.Remove(f.path)
		}
	}

	// 删除超过最大天数的
	cutoff := time.Now().AddDate(0, 0, -l.maxAge)
	for _, f := range files {
		if f.modTime.Before(cutoff) {
			os.Remove(f.path)
		}
	}
}

// Debug 记录调试日志（灰色）
func Debug(format string, args ...interface{}) {
	if defaultLogger != nil {
		defaultLogger.log(DEBUG, format, args...)
	}
}

// Info 记录信息日志（绿色）
func Info(format string, args ...interface{}) {
	if defaultLogger != nil {
		defaultLogger.log(INFO, format, args...)
	}
}

// Warn 记录警告日志（黄色）
func Warn(format string, args ...interface{}) {
	if defaultLogger != nil {
		defaultLogger.log(WARN, format, args...)
	}
}

// Error 记录错误日志（红色）
func Error(format string, args ...interface{}) {
	if defaultLogger != nil {
		defaultLogger.log(ERROR, format, args...)
	}
}

// Fatal 记录致命错误并退出（红底白字）
func Fatal(format string, args ...interface{}) {
	if defaultLogger != nil {
		defaultLogger.log(FATAL, format, args...)
	}
	os.Exit(1)
}

// SetLevel 设置日志级别
func SetLevel(level string) {
	if defaultLogger == nil {
		return
	}
	switch level {
	case "debug":
		defaultLogger.level = DEBUG
	case "info":
		defaultLogger.level = INFO
	case "warn":
		defaultLogger.level = WARN
	case "error":
		defaultLogger.level = ERROR
	}
}

// Close 关闭日志
func Close() {
	if defaultLogger != nil && defaultLogger.file != nil {
		defaultLogger.file.Close()
	}
}

// 兼容标准库log接口
var std = log.New(os.Stderr, "", log.LstdFlags)
