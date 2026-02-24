#include "logger.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>

#define LOG_QUEUE_SIZE 256
#define LOG_MSG_SIZE   512

typedef struct {
    LogLevel level;
    char     msg[LOG_MSG_SIZE];
    time_t   ts;
} LogMsg;

static LogMsg          g_queue[LOG_QUEUE_SIZE];
static int             g_head    = 0;
static int             g_tail    = 0;
static int             g_count   = 0;
static int             g_running = 0;
static FILE           *g_logfile = NULL;
static pthread_t       g_thread;
static pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_cond  = PTHREAD_COND_INITIALIZER;

static const char *level_str[] = { "DEBUG", "INFO ", "WARN ", "ERROR" };

static void *logger_thread(void *arg) {
    (void)arg;
    while (1) {
        pthread_mutex_lock(&g_mutex);
        while (g_count == 0 && g_running)
            pthread_cond_wait(&g_cond, &g_mutex);

        if (g_count == 0 && !g_running) {
            pthread_mutex_unlock(&g_mutex);
            break;
        }

        LogMsg msg = g_queue[g_head];
        g_head  = (g_head + 1) % LOG_QUEUE_SIZE;
        g_count--;
        pthread_mutex_unlock(&g_mutex);

        if (g_logfile) {
            char timebuf[32];
            struct tm *tm_info = localtime(&msg.ts);
            strftime(timebuf, sizeof(timebuf), "%Y-%m-%d %H:%M:%S", tm_info);
            fprintf(g_logfile, "[%s] [%s] %s\n", timebuf, level_str[msg.level], msg.msg);
            fflush(g_logfile);
        }
    }
    return NULL;
}

int logger_init(const char *log_file) {
    g_logfile = fopen(log_file, "a");
    if (!g_logfile) return -1;
    g_running = 1;
    return pthread_create(&g_thread, NULL, logger_thread, NULL);
}

void logger_log(LogLevel level, const char *fmt, ...) {
    LogMsg msg;
    msg.level = level;
    msg.ts    = time(NULL);

    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg.msg, sizeof(msg.msg), fmt, ap);
    va_end(ap);

    /* Print WARN/ERROR directly to stderr as well */
    if (level >= LOG_WARN)
        fprintf(stderr, "[%s] %s\n", level_str[level], msg.msg);

    pthread_mutex_lock(&g_mutex);
    if (g_count < LOG_QUEUE_SIZE) {
        g_queue[g_tail] = msg;
        g_tail  = (g_tail + 1) % LOG_QUEUE_SIZE;
        g_count++;
        pthread_cond_signal(&g_cond);
    }
    pthread_mutex_unlock(&g_mutex);
}

void logger_destroy(void) {
    pthread_mutex_lock(&g_mutex);
    g_running = 0;
    pthread_cond_signal(&g_cond);
    pthread_mutex_unlock(&g_mutex);
    pthread_join(g_thread, NULL);
    if (g_logfile) {
        fclose(g_logfile);
        g_logfile = NULL;
    }
}
