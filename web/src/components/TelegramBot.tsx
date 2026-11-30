import { useEffect, useState } from 'react'
import { Alert, App, Button, Card, Checkbox, Form, Input, List, Modal, Popconfirm, Select, Space, Table, Typography } from 'antd'
import { DeleteOutlined, SendOutlined } from '@ant-design/icons'
import { del, get, post, put } from '../api'
import { useJobs } from './Jobs'
import type { NodeView } from '../types'
import { fmtTime } from '../util'

interface BotData {
  node_id: number
  has_token: boolean
  chats: { id: number; name: string; added: string }[]
  alerts: Record<string, boolean>
  pair_code?: string
  pair_expires?: string
  bot_seen?: string
  bot_telegram?: string
}

const ALERTS: [string, string][] = [
  ['servers', 'Сервер недоступен / снова на связи'],
  ['chain', 'Цепочка не работает / восстановилась'],
  ['wdtt', 'Сервер WDTT остановился / запустился'],
  ['security', 'Вход в панель с нового адреса, подбор пароля, нужна перезагрузка'],
  ['jobs', 'Ошибки задач'],
]

/** Telegram bot: where it runs, its token, alerts and paired chats. */
export default function TelegramBot({ nodes }: { nodes: NodeView[] }) {
  const [data, setData] = useState<BotData | null>(null)
  const [busy, setBusy] = useState(false)
  const [form] = Form.useForm()
  const { message } = App.useApp()
  const { track } = useJobs()
  const load = () => get<BotData>('/api/bot').then(setData).catch((e) => message.error(e.message))
  useEffect(() => {
    load()
    const t = setInterval(load, 10000)
    return () => clearInterval(t)
  }, [])
  useEffect(() => {
    if (data) form.setFieldsValue({ node_id: data.node_id || undefined, alerts: Object.keys(data.alerts).filter((k) => data.alerts[k]) })
  }, [data?.node_id, JSON.stringify(data?.alerts)])
  if (!data) return <Card title="Telegram-бот" loading />

  const save = async (nodeID?: number) => {
    const v = form.getFieldsValue()
    setBusy(true)
    try {
      const alerts = Object.fromEntries(ALERTS.map(([k]) => [k, (v.alerts || []).includes(k)]))
      const r = await put<{ job_id?: number }>('/api/bot', { node_id: nodeID ?? v.node_id ?? 0, token: v.token || '', alerts })
      form.setFieldValue('token', '')
      if (r.job_id) track(r.job_id, () => load())
      else message.success('Сохранено')
      load()
    } catch (e: any) {
      message.error(e.message)
    } finally {
      setBusy(false)
    }
  }
  const code = async () => {
    try {
      await post('/api/bot/code')
      load()
    } catch (e: any) {
      message.error(e.message)
    }
  }
  const test = async () => {
    await post('/api/bot/test')
    message.success('Сообщение отправится в течение 10 секунд')
  }
  const options = nodes.filter((n) => n.local || n.cf_node_id).map((n) => ({ value: n.id, label: n.local ? `${n.name} (сервер панели)` : n.name }))
  const enabled = data.node_id > 0

  return (
    <Card title="Telegram-бот">
      <Typography.Paragraph type="secondary">
        Присылает уведомления и отвечает на <Typography.Text code>/status</Typography.Text> — состояние серверов, цепочки и WDTT без адресов и ключей. Бот не открывает портов: он сам обращается к Telegram и к панели через Mesh. Выберите сервер, с которого Telegram доступен (обычно выходной).
      </Typography.Paragraph>
      <Form form={form} layout="vertical">
        <Form.Item name="token" label="Токен бота" extra={data.has_token ? 'Токен сохранён. Введите новый, чтобы заменить.' : 'Создайте бота у @BotFather и вставьте токен.'}>
          <Input.Password placeholder={data.has_token ? '••••••••' : '123456789:AA…'} autoComplete="off" />
        </Form.Item>
        <Form.Item name="node_id" label="Сервер, на котором работает бот">
          <Select allowClear placeholder="Бот выключен" options={options} />
        </Form.Item>
        <Form.Item name="alerts" label="Уведомлять о событиях">
          <Checkbox.Group options={ALERTS.map(([value, label]) => ({ value, label }))} style={{ display: 'grid', gap: 4 }} />
        </Form.Item>
        <Space wrap>
          <Button type="primary" loading={busy} onClick={() => save()}>
            Сохранить и применить
          </Button>
          {enabled && (
            <Popconfirm title="Выключить бота?" okText="Выключить" cancelText="Отмена" onConfirm={() => save(0)}>
              <Button danger>Выключить</Button>
            </Popconfirm>
          )}
        </Space>
      </Form>
      {enabled && (
        <>
          {(() => {
            const seen = data.bot_seen ? (Date.now() - new Date(data.bot_seen).getTime()) / 1000 : Infinity
            if (seen > 90) return <Alert style={{ marginTop: 16 }} type="warning" showIcon title="Бот не выходит на связь с панелью" description="Он запускается после применения настроек; если сообщение не исчезает через минуту, проверьте журнал задач." />
            if (data.bot_telegram && data.bot_telegram !== 'ok')
              return <Alert style={{ marginTop: 16 }} type="error" showIcon title="С этого сервера Telegram недоступен" description={`${data.bot_telegram}. Выберите сервер за пределами сетей, где Telegram заблокирован.`} />
            return <Alert style={{ marginTop: 16 }} type="success" showIcon title="Бот работает: панель и Telegram доступны" />
          })()}
          <Typography.Title level={5} style={{ marginTop: 20 }}>
            Чаты
          </Typography.Title>
          {data.pair_code ? (
            <Alert
              type="info"
              showIcon
              title={
                <span>
                  Отправьте боту: <Typography.Text code copyable>{`/start ${data.pair_code}`}</Typography.Text>
                </span>
              }
              description={`Код одноразовый, действует до ${new Date(data.pair_expires!).toLocaleTimeString()}.`}
            />
          ) : (
            <Button onClick={code}>Привязать чат</Button>
          )}
          <List
            style={{ marginTop: 12 }}
            size="small"
            locale={{ emptyText: 'Чатов пока нет' }}
            dataSource={data.chats}
            renderItem={(c) => (
              <List.Item
                actions={[
                  <Popconfirm key="d" title="Отвязать чат?" okText="Отвязать" cancelText="Отмена" onConfirm={() => del(`/api/bot/chats/${c.id}`).then(load)}>
                    <Button type="text" size="small" danger icon={<DeleteOutlined />} />
                  </Popconfirm>,
                ]}
              >
                {c.name || c.id} <Typography.Text type="secondary">· с {new Date(c.added).toLocaleDateString()}</Typography.Text>
              </List.Item>
            )}
          />
          {data.chats.length > 0 && (
            <Button icon={<SendOutlined />} style={{ marginTop: 8 }} onClick={test}>
              Проверить уведомления
            </Button>
          )}
        </>
      )}
      <BotQueue />
    </Card>
  )
}

interface QueueItem {
  id: number
  at: string
  kind: string
  text: string
}

interface QueueData {
  known: boolean
  running: boolean
  total: number
  items: QueueItem[]
}

const KINDS: Record<string, string> = {
  server: 'Серверы',
  chain: 'Цепочка',
  wdtt: 'WDTT',
  security: 'Безопасность',
  jobs: 'Задачи',
  update: 'Обновление',
  test: 'Проверка',
}

const messagesWord = (n: number) => (n % 10 === 1 && n % 100 !== 11 ? 'сообщение' : n % 10 >= 2 && n % 10 <= 4 && (n % 100 < 10 || n % 100 >= 20) ? 'сообщения' : 'сообщений')

/** What the bot would send next: seen and pruned before it floods the chat. */
function BotQueue() {
  const [q, setQ] = useState<QueueData | null>(null)
  const [open, setOpen] = useState(false)
  const [selected, setSelected] = useState<number[]>([])
  const [busy, setBusy] = useState(false)
  const { message } = App.useApp()
  const load = () =>
    get<QueueData>('/api/bot/queue')
      .then(setQ)
      .catch(() => {})
  useEffect(() => {
    load()
    const t = setInterval(load, 10000)
    return () => clearInterval(t)
  }, [])
  if (!q || (!q.known && q.running)) return null

  const act = async (f: () => Promise<unknown>, done: string) => {
    setBusy(true)
    try {
      await f()
      setSelected([])
      message.success(done)
      await load()
    } catch (e: any) {
      message.error(e.message)
    } finally {
      setBusy(false)
    }
  }
  const drop = () => act(() => post('/api/bot/queue/skip', { ids: selected }), 'Удалено из очереди')
  const clear = () => act(() => post('/api/bot/queue/clear'), 'Очередь очищена').then(() => setOpen(false))

  // Off, and the server it ran on has not reported where it stopped yet.
  if (!q.known)
    return (
      <>
        <Typography.Title level={5} style={{ marginTop: 20 }}>
          Очередь сообщений
        </Typography.Title>
        <Typography.Paragraph type="secondary">
          Бот выключен. Включённый снова на сервере, где он уже работал, он отправит события, накопившиеся с тех пор. Список появится, когда сервер сообщит, где бот
          остановился; не дожидаясь этого, можно просто не отправлять накопившееся.
        </Typography.Paragraph>
        <Popconfirm title="Не отправлять накопившееся?" description="Бот начнёт с новых событий." okText="Не отправлять" cancelText="Отмена" onConfirm={clear}>
          <Button loading={busy}>Не отправлять накопившееся</Button>
        </Popconfirm>
      </>
    )

  return (
    <>
      <Typography.Title level={5} style={{ marginTop: 20 }}>
        Очередь сообщений
      </Typography.Title>
      {q.total === 0 ? (
        <Typography.Text type="secondary">{q.running ? 'Пусто: всё отправлено.' : 'Пусто: при запуске бот не отправит ничего из прошлого.'}</Typography.Text>
      ) : (
        <Alert
          type={q.running ? 'info' : 'warning'}
          showIcon
          title={q.running ? `Ждут отправки: ${q.total} ${messagesWord(q.total)}` : `При запуске бот отправит ${q.total} ${messagesWord(q.total)}`}
          description="Это события, накопившиеся, пока бот их не отправлял. Удалите ненужные, чтобы не засыпать чат."
          action={
            <Button size="small" onClick={() => setOpen(true)}>
              Открыть
            </Button>
          }
        />
      )}
      <Modal
        open={open}
        title={`Очередь сообщений бота: ${q.total}`}
        width={820}
        onCancel={() => setOpen(false)}
        footer={
          <Space wrap>
            <Button danger disabled={!selected.length} loading={busy} onClick={drop}>
              Удалить выбранные{selected.length ? ` (${selected.length})` : ''}
            </Button>
            <Popconfirm
              title="Очистить всю очередь?"
              description="Бот не отправит ни одного из этих сообщений. Новые события он будет присылать как обычно."
              okText="Очистить"
              cancelText="Отмена"
              onConfirm={clear}
            >
              <Button danger type="primary" disabled={!q.total} loading={busy}>
                Очистить всю очередь
              </Button>
            </Popconfirm>
            <Button onClick={() => setOpen(false)}>Закрыть</Button>
          </Space>
        }
      >
        <Typography.Paragraph type="secondary">
          Удалённые сообщения пропадают только из очереди бота — в журнале событий панели они остаются.
          {q.total > q.items.length && ` Показаны первые ${q.items.length} из ${q.total}; «Очистить всю очередь» удаляет все.`}
        </Typography.Paragraph>
        <Table<QueueItem>
          rowKey="id"
          size="small"
          dataSource={q.items}
          rowSelection={{ selectedRowKeys: selected, onChange: (keys) => setSelected(keys as number[]) }}
          pagination={{ pageSize: 50, hideOnSinglePage: true, showSizeChanger: false }}
          scroll={{ y: 420 }}
          columns={[
            { title: 'Время', dataIndex: 'at', width: 150, render: (v: string) => fmtTime(v) },
            { title: 'Раздел', dataIndex: 'kind', width: 120, render: (k: string) => KINDS[k] || k },
            { title: 'Сообщение', dataIndex: 'text' },
          ]}
        />
      </Modal>
    </>
  )
}
