using System;
using System.IO;
using System.Drawing;
using System.Text;
using System.ComponentModel;
using System.Windows.Forms;

namespace TextEncryption
{
    class MainForm : Form
    {
        [STAThread]
        static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
        }

        string[] names = { "Шифр Цезаря", "Шифр Виженера", "AES-256" };
        Cipher[] algorithms = { new CaesarCipher(), new VigenereCipher(), new AesCipher() };
        Panel editor = new Panel();
        Panel generator = new Panel();
        Panel menu = new Panel();
        Button editorButton;
        Button generatorButton;
        ComboBox algorithm = new ComboBox();
        TextBox key = new TextBox();
        TextBox input = new TextBox();
        TextBox output = new TextBox();
        CheckBox show = new CheckBox();
        Label keyLabel;
        Label status;
        string sourcePath;
        NumericUpDown length = new NumericUpDown();
        CheckBox[] options = new CheckBox[4];
        TextBox result = new TextBox();

        // Пока идёт обработка, форма остаётся доступной для перерисовки.
        BackgroundWorker worker = new BackgroundWorker();
        Cipher cipher;
        string message;
        string password;
        bool encrypt;

        public MainForm()
        {
            Text = "Шифрование текста";
            Font = new Font("Microsoft Sans Serif", 9);
            AutoScaleMode = AutoScaleMode.Font;
            ClientSize = new Size(894, 520);
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;

            menu.SetBounds(12, 15, 152, 455);
            menu.BorderStyle = BorderStyle.FixedSingle;
            Controls.Add(menu);
            editorButton = ButtonAt(menu, "Шифрование", 8, 10, 134, EditorClick);
            generatorButton = ButtonAt(menu, "Генератор", 8, 49, 134, GeneratorClick);
            editor.SetBounds(158, 6, 744, 469);
            generator.Bounds = editor.Bounds;
            Controls.Add(editor);
            Controls.Add(generator);
            status = Caption(this, "", 12, 482, 868);
            status.BorderStyle = BorderStyle.Fixed3D;
            status.AutoEllipsis = true;
            worker.DoWork += Calculate;
            worker.RunWorkerCompleted += ShowResult;

            BuildEditor(editor);
            BuildGenerator(generator);
            SelectPage(false);
        }

        void EditorClick(object sender, EventArgs e)
        {
            SelectPage(false);
        }

        void GeneratorClick(object sender, EventArgs e)
        {
            SelectPage(true);
        }

        void SelectPage(bool generate)
        {
            editor.Visible = !generate;
            generator.Visible = generate;
            editorButton.Enabled = generate;
            generatorButton.Enabled = !generate;
            status.Text = "";
        }

        Label Caption(Control parent, string text, int x, int y, int width)
        {
            Label label = new Label();
            label.Text = text;
            label.TextAlign = ContentAlignment.MiddleLeft;
            label.SetBounds(x, y, width, 27);
            parent.Controls.Add(label);
            return label;
        }

        Button ButtonAt(Control page, string text, int x, int y, int width, EventHandler handler)
        {
            Button button = new Button();
            button.Text = text;
            button.SetBounds(x, y, width, 31);
            button.Click += handler;
            page.Controls.Add(button);
            return button;
        }

        void BuildEditor(Panel page)
        {
            Caption(page, "Алгоритм", 22, 8, 300);
            algorithm.DropDownStyle = ComboBoxStyle.DropDownList;
            algorithm.Items.AddRange(names);
            algorithm.SetBounds(22, 38, 337, 30);
            page.Controls.Add(algorithm);
            keyLabel = Caption(page, "", 383, 8, 173);
            key.SetBounds(383, 38, 339, 30);
            page.Controls.Add(key);
            show.Text = "Показать пароль";
            show.SetBounds(562, 8, 160, 26);
            show.CheckedChanged += ShowPasswordChanged;
            page.Controls.Add(show);
            algorithm.SelectedIndexChanged += AlgorithmChanged;
            algorithm.SelectedIndex = 0;
            Caption(page, "Исходный текст", 22, 84, 340);
            ButtonAt(page, "Открыть TXT", 569, 79, 153, OpenText);
            Caption(page, "Результат", 22, 252, 340);
            ButtonAt(page, "Сохранить TXT", 569, 247, 153, SaveText);
            AddTextBox(input, 123);
            AddTextBox(output, 291);
            output.ReadOnly = true;
            output.BackColor = SystemColors.Window;
            ButtonAt(page, "Зашифровать", 22, 425, 160, EncryptClick);
            ButtonAt(page, "Расшифровать", 194, 425, 160, DecryptClick);
            ButtonAt(page, "Копировать результат", 508, 425, 214, CopyResultClick);
        }

        void AddTextBox(TextBox box, int y)
        {
            box.Multiline = true;
            box.MaxLength = 0;
            box.ScrollBars = ScrollBars.Vertical;
            box.SetBounds(22, y, 700, 112);
            editor.Controls.Add(box);
        }

        void ShowPasswordChanged(object sender, EventArgs e)
        {
            key.UseSystemPasswordChar = algorithm.SelectedIndex == 2 && !show.Checked;
        }

        void AlgorithmChanged(object sender, EventArgs e)
        {
            output.Clear();
            key.Clear();
            show.Checked = false;
            show.Visible = algorithm.SelectedIndex == 2;
            key.UseSystemPasswordChar = algorithm.SelectedIndex == 2;
            status.Text = "Учебный шифр. При неверном ключе результат может оказаться нечитаемым.";

            switch (algorithm.SelectedIndex)
            {
                case 0:
                    keyLabel.Text = "Сдвиг (целое число)";
                    key.Text = "7";
                    break;
                case 1:
                    keyLabel.Text = "Ключевое слово";
                    break;
                case 2:
                    keyLabel.Text = "Пароль";
                    status.Text = "Для расшифрования потребуется тот же пароль.";
                    break;
            }
        }

        void EncryptClick(object sender, EventArgs e)
        {
            ProcessText(true);
        }

        void DecryptClick(object sender, EventArgs e)
        {
            ProcessText(false);
        }

        void ProcessText(bool isEncryption)
        {
            if (input.TextLength == 0)
            {
                status.Text = "Введите текст или откройте TXT.";
                return;
            }

            cipher = algorithms[algorithm.SelectedIndex];
            message = input.Text;
            password = key.Text;
            encrypt = isEncryption;
            output.Clear();
            menu.Enabled = false;
            editor.Enabled = false;
            status.Text = "Обработка текста…";
            worker.RunWorkerAsync();
        }

        void Calculate(object sender, DoWorkEventArgs e)
        {
            if (encrypt)
                e.Result = cipher.Encrypt(message, password);
            else
                e.Result = cipher.Decrypt(message, password);
        }

        void ShowResult(object sender, RunWorkerCompletedEventArgs e)
        {
            message = null;
            password = null;
            if (IsDisposed)
                return;
            menu.Enabled = true;
            editor.Enabled = true;

            if (e.Error != null)
            {
                status.Text = e.Error.Message;
                if (e.Error is FormatException)
                    status.Text = "Проверьте формат шифротекста AES-256 (TC1:).";
                return;
            }

            output.Text = (string)e.Result;
            if (encrypt)
                status.Text = "Текст зашифрован.";
            else
                status.Text = "Расшифрование завершено.";
        }

        void CopyResultClick(object sender, EventArgs e)
        {
            Copy(output.Text);
        }

        void Copy(string value)
        {
            if (value.Length == 0)
            {
                status.Text = "Нет текста для копирования.";
                return;
            }
            try
            {
                Clipboard.SetText(value);
                status.Text = "Скопировано в буфер обмена.";
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message);
            }
        }

        void OpenText(object sender, EventArgs e)
        {
            try
            {
                OpenTextFile();
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message);
            }
        }

        void OpenTextFile()
        {
            using (OpenFileDialog dialog = new OpenFileDialog())
            {
                dialog.Filter = "Текст UTF-8 (*.txt)|*.txt";
                if (dialog.ShowDialog(this) != DialogResult.OK)
                    return;
                if (input.TextLength + output.TextLength > 0 &&
                    MessageBox.Show(this, "Заменить текущий текст и очистить результат?", Text,
                    MessageBoxButtons.YesNo) != DialogResult.Yes) return;
                string text = File.ReadAllText(dialog.FileName, new UTF8Encoding(false, true));
                if (text.Contains("\0"))
                    throw new ArgumentException("Откройте текстовый файл UTF-8.");
                input.Text = text;
                output.Clear();
                sourcePath = dialog.FileName;
                if (text.TrimStart().StartsWith("TC1:", StringComparison.Ordinal))
                    algorithm.SelectedIndex = 2;
                status.Text = "Открыт файл " + Path.GetFileName(sourcePath);
            }
        }

        void SaveText(object sender, EventArgs e)
        {
            try
            {
                SaveTextFile();
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message);
            }
        }

        void SaveTextFile()
        {
            if (output.TextLength == 0)
            {
                status.Text = "Сначала получите результат.";
                return;
            }
            using (SaveFileDialog dialog = new SaveFileDialog())
            {
                dialog.Filter = "Текст UTF-8 (*.txt)|*.txt";
                dialog.FileName = "result.txt";
                if (dialog.ShowDialog(this) != DialogResult.OK)
                    return;
                if (string.Equals(sourcePath, dialog.FileName, StringComparison.OrdinalIgnoreCase))
                    throw new ArgumentException("Выберите другое имя, чтобы сохранить оригинал.");
                File.WriteAllText(dialog.FileName, output.Text, new UTF8Encoding(false));
                status.Text = "Сохранено в " + dialog.FileName;
            }
        }

        void BuildGenerator(Panel page)
        {
            Caption(page, "Генератор паролей", 28, 12, 500).Font = new Font(Font, FontStyle.Bold);
            Caption(page, "Длина пароля (8–64)", 28, 72, 220);
            length.Minimum = 8;
            length.Maximum = 64;
            length.Value = 16;
            length.SetBounds(260, 72, 90, 28);
            page.Controls.Add(length);
            string[] labels = { "Прописные буквы (A–Z)", "Строчные буквы (a–z)", "Цифры (0–9)", "Спецсимволы (!@#…)" };
            for (int i = 0; i < 4; i++)
            {
                options[i] = new CheckBox();
                options[i].Text = labels[i];
                options[i].Checked = true;
                options[i].SetBounds(28 + i % 2 * 350, 124 + i / 2 * 39, 320, 30);
                page.Controls.Add(options[i]);
            }
            Caption(page, "Сгенерированный пароль", 28, 223, 430);
            result.ReadOnly = true;
            result.BackColor = SystemColors.Window;
            result.SetBounds(28, 257, 680, 30);
            page.Controls.Add(result);
            ButtonAt(page, "Сгенерировать", 28, 311, 165, GenerateClick);
            ButtonAt(page, "Копировать", 205, 311, 145, CopyPasswordClick);
            ButtonAt(page, "Использовать в AES-256", 362, 311, 235, UsePasswordClick);
        }

        void GenerateClick(object sender, EventArgs e)
        {
            bool[] selected = new bool[4];
            for (int i = 0; i < options.Length; i++)
                selected[i] = options[i].Checked;

            try
            {
                result.Text = PasswordGenerator.Generate((int)length.Value, selected);
                status.Text = "Пароль готов.";
            }
            catch (Exception ex)
            {
                result.Clear();
                MessageBox.Show(ex.Message);
            }
        }

        void CopyPasswordClick(object sender, EventArgs e)
        {
            Copy(result.Text);
        }

        void UsePasswordClick(object sender, EventArgs e)
        {
            if (result.TextLength == 0)
            {
                status.Text = "Сначала создайте пароль.";
                return;
            }

            algorithm.SelectedIndex = 2;
            show.Checked = false;
            key.Text = result.Text;
            SelectPage(false);
            status.Text = "Пароль перенесён.";
        }
    }
}
